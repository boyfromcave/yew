<!-- Copyright (c) 2026 The Ycash developers -->
<!-- Distributed under the MIT software license, see the accompanying -->
<!-- file LICENSE or https://www.opensource.org/licenses/mit-license.php . -->

# CL-24 evidence: the joining run on real nodes, ycash6 and kogany legs (2026-12-26)

Plan: workspace `docs/plans/beta7/sections/clients.md` CL-24. Two legs of `cl24_run.py`: the ycash6 leg (node 1 =
yewd on ycash6 `-disablewallet`) and the kogany leg (node 1 = yewd on koganyd, `KOGANYD=`); YecWallet's run on
ycashd and, as its scenario 7, on koganyd + yewd.

## Builds

| tree | commit | binary |
|---|---|---|
| ycash6 `b7/batch-1` | `21bf6d11f9a722c605634cd87b9949d5910278a8` | `src/ycashd` (`v6.25.0-beta6-21bf6d11f`; the version is bumped at the release) |
| ycash-dd `b7/batch-1` | `bb3b2ac679cee6c3383c1215feefc1a6f3331cf4` | `src/ycashd` (`v4.5.0-bb3b2ac67`) |
| yew `b7/batch-1` | `ee60e0f413ac5b53c5e7e4abefec4e17bec5802a` | `yewd/target/debug/{yewd,yewd-signer}` (a debug build: its signing times are upper bounds) |
| yecwallet-dd `b7/batch-1` | `55973c0cd321407467cd2aed2b9a4d36fd886246` | `build/bin/yecwallet.app`, `build/bin/multisig_live_test` (Debug) |
| lightwalletd-dd `upgrade/pqready` (CL-22 merged, #33) | `0ae6a6a0347948584576d8d2da9481f1669d6f9e` | `lightwalletd` |
| kogany `b7/batch-1` | `0f168b3e355c64df129661de7edc47fe092a5d20` | `koganyd` (`cargo build --release --locked -p kogany --bin koganyd --features "default-release-binaries ycash yugen"`, the release workflow's features; `koganyd 1.9.0-ycash.beta6+kogany.925.g0f168b3e355c`) |

The kogany leg and YecWallet's scenario 7 ran the same ycashd, yewd (debug, `ee60e0f`) and lightwalletd binaries as
the ycash6 leg. The ycash6 leg ran `cl24_run.py` as of `4b569ab`; the kogany leg ran this revision, whose step 5
records what each mempool holds of the sends (after up to 20 s of relay) and mines them, instead of waiting for equal
mempools, which koganyd's chain limit (defect 5) never gives.

## Commands

```bash
# the yewd run (steps 1 to 4, 6; step 5's sends)
LWD_BIN=$SCRATCH/bin/lightwalletd DD_BIN=$YDD/src/ycashd YCASH6_QA=$Y6/qa/rpc-tests ZCASHD=$Y6/src/ycashd \
  YEWD_BIN_PAIR=$YEW/yewd/target/debug/yewd CL24_OUT=$SCRATCH/run7 \
  $WORKSPACE/.venv/bin/python scripts/real-run/beta7/cl24_run.py --tmpdir=$SCRATCH/run7/t --portseed=241 --nocleanup
# the kogany leg: the same run with node 1 = koganyd + yewd (ycash6 qa's column-3 pair)
KOGANYD=$KG/koganyd LWD_BIN=$SCRATCH/bin/lightwalletd LWD_PORT=29581 DD_BIN=$YDD/src/ycashd YCASH6_QA=$Y6/qa/rpc-tests \
  ZCASHD=$Y6/src/ycashd YEWD_BIN_PAIR=$YEW/yewd/target/debug/yewd CL24_OUT=$SCRATCH/kg4 \
  $WORKSPACE/.venv/bin/python -u scripts/real-run/beta7/cl24_run.py --tmpdir=$SCRATCH/kg4/t --portseed=245 --nocleanup
# YecWallet (step 5, the design scenarios; scenario 7 on koganyd + yewd)
OUT=$SCRATCH/ywl-run YCASHD=$Y6/src/ycashd YECWALLET=build/bin/yecwallet.app/Contents/MacOS/yecwallet \
  MULTISIG_LIVE_TEST=build/bin/multisig_live_test KOGANYD=$KG/koganyd YEWD=$YEW/yewd/target/debug/yewd \
  python3 contrib/beta7-regtest/run.py      # in yecwallet-dd
# CL-18: ycashd_rpc.json recorded again from this ycashd, full run then --forwarded, into a copy
YCASH6_QA=$Y6/qa/rpc-tests ZCASHD=$Y6/src/ycashd python yewd/qa/gen_ycashd_rpc_table.py --out=$SCRATCH/new.json ...
```

Every call and its answer, refusals included: `recorded/calls.jsonl` and `recorded/run.log` (ycash6 leg),
`recorded/kogany/` (kogany leg: `calls.jsonl`, `results.json`, `pqfeatures.json`, `run.log`); YecWallet's in
yecwallet-dd `contrib/beta7-regtest/recorded/` (`k-*` files: scenario 7). Regtest: PQREADY 5, Falcon 5, Bonsai 130, first use 150,
`-pqmultisigforms`. Nodes: ycashd-0 miner (`-txindex -insightexplorer`), yewd (ycash6 `-disablewallet` + yewd),
ycashd-2 (the YecWallet node), ycash-dd, ycashd-4 (restore, from the vector phrase). In the kogany leg node 1 is
`yewd-kogany`: koganyd with ycash6 qa's pair config (`test_framework/kogany.py` `yewd_kogany_config`), to which
`cl24_run.py` adds the two beta7 regtest heights the harness has no row for (`pq_bonsai_height`,
`pq_features_use_height`; koganyd builds the multisig forms always, so `-pqmultisigforms` has no key).

## Steps

### ycash6 leg

| step | result | what ran |
|---|---|---|
| 1 N-1, N-4 | PASS | `pqfeatures` before and from H_U identical on ycashd-0, yewd, ycashd-2; same shape as every fixture answer of yew `core/tests/fixtures/beta7_blockchaininfo.json` and yecwallet `tests/data/blockchaininfo/beta7-regtest-*.json`. ycash-dd answers `sharedsignatures` and `multisig`, no `bonsai`. The ten `pqmultisig_*` answers of ycashd and yewd have the same keys; against yecwallet `tests/data/multisig/*.json` one difference, fixed: defect 4 |
| 2 2-of-3 | PASS (ycashd and yewd seats) | each of ycashd-0, yewd, ycashd-2 builds, the other two sign in both orders, combine, finalize: 6 spends mined. Seat 0 is ycashd-0 here; the YEW light wallet holds it in step 2y (below, "YEW light seat") |
| 3 shared signatures | PASS | 1, 10, 50 coins, both schemes, yewd and ycashd: one full signature each, mined by ycashd-0 and in the tip block of yewd, ycashd-2 and ycash-dd. yewd's size and fee equal ycashd's in all 6 cells (CL-18) |
| 4 Bonsai | FAIL (defects 1 to 3, with fix agents) | ycashd receive, spend (one signature, count 1) and restore from the phrase pass; yewd receives and spends, but defects 1 and 2; restore count: defect 3. The half-limit warning needs a test limit (`CPQBonsaiCounters` `limitForTests`): not reachable on a node; the limit is shown (`pqsignatures.limit` 2,097,152) |
| 5 scenarios, quick sends | PASS (1, 2, 3, 4, 6) | six `sendtoaddress` each on ycashd-0, yewd, ycashd-2, ycash-dd, one block. YecWallet scenarios 1, 2, 3, 4, 6: every check passes, `multisig_live_test` 3/3 against this ycashd. Scenario 5 (fast-testnet profile) is not a regtest scenario; 7 is in the kogany leg below |
| 6 node half | PASS for CL-13/19 node side, CL-18 (shared), CL-22, CL-23e; CL-23f in x402-ycash | CL-23e: `getcoinbasetemplatefor` pays `rqb…`, refuses `rqk…` ("a multisig address cannot receive a coinbase"). N-2 / CL-22: `getaddressutxos`/`getaddresstxids`/`getaddressbalance` and lightwalletd `GetAddressUtxos`/`GetTaddressTxids` answer for `rqk…` (8 utxos, 14 txids) and `rqb…` (0, 4), the same counts as the node. `ycashd_rpc.json` recorded again: identical to yew's file |

### kogany leg (`recorded/kogany/`)

| step | result | what ran |
|---|---|---|
| 1 N-1, N-4 | PASS | `pqfeatures` before and from H_U identical on ycashd-0, yewd-kogany, ycashd-2; the N-4 shapes of yewd-kogany equal ycashd's |
| 2 2-of-3 | PASS | each of ycashd-0, yewd-kogany, ycashd-2 builds, the other two sign in both orders: 6 spends mined. Every refusal of the table below, with yewd-kogany in yewd's place, refused with the same error name |
| 3 shared signatures | PASS | the 12 merges: yewd-kogany's size and fee equal ycashd's and the ycash6 leg's yewd in all 6 cells; each block taken by ycashd-0, yewd-kogany (koganyd), ycashd-2, ycash-dd |
| 4 Bonsai | FAIL (defects 1 to 3) | as the ycash6 leg: yewd-kogany receives and spends (fee 79,500, no `pqsignatures`), ycashd-4's restore count 1,024 |
| 5 quick sends | FAIL (defect 5) | ycashd-0 (six coins of its own): 6 sent, 6 held by every mempool, 6 mined. yewd-kogany: send 4 of 6 refused `64: too-long-mempool-chain` (each send spends the previous one's change), 3 mined. ycashd-2 and ycash-dd (one coin each, a chain of 6): every ycashd mempool holds 6, koganyd 3; all 6 mined, and koganyd takes the block |
| 6 node half | PASS | CL-23e as the ycash6 leg; N-2 / CL-22: `rqk…` 8 utxos, 14 txids, `rqb…` 0, 4, lightwalletd the same counts |
| YecWallet scenario 7 | FAIL (defect 6) | scenarios 1, 2, 3 on koganyd + yewd: every node check passes (PQREADY pending at 105, active at 111; a post-quantum send from 110; Vault pending at 140, `nextblock` Vault at 149, active at 150, `invalidateblock` back to 140 pending again; Yugen pending at 192, active at 208; `yed_*` not registered without an attestor set, as on ycashd). The `getblockchaininfo` answers are the ycashd answers' gate fields exactly (featuregate_test `koganyParity`). YecWallet itself aborts at start on the pair, all 4 runs: defect 6 |

`core/tests/beta7_recorded.rs` reads both legs: `node_containers_and_the_core_refusals` (ycash6 leg),
`kogany_leg_containers_and_the_core_refusals` (the same core refusals on the kogany leg's containers: made by ycashd,
first signed by yewd-kogany) and `kogany_leg_matches_the_ycash6_leg` (steps 1, 2, 3, 6 pass; every non-Bonsai merge
cell of yewd-kogany and ycashd-2 equals the ycash6 leg's in bytes and fee, has one full signature and was in the tip
block of every node, koganyd included; 6 finalized 2-of-3 spends). yecwallet-dd `tests/featuregate_test.cpp`
`koganyParity` reads the 7 checkpoints of scenarios 1 to 3 recorded on ycashd and on koganyd + yewd
(`tests/data/blockchaininfo/{ycash6,kogany}-regtest-run-*.json`).

### Refusals exercised

Node side, on ycashd and yewd (`recorded/run.log`, lines `REFUSED`; the kogany leg's are the same answers):

| refusal | how | answer |
|---|---|---|
| fewer than k | finalize with one signature | `pqmultisig-incomplete: 1 of 2 signatures` |
| the same signer twice | sign again, then finalize | nothing added; `pqmultisig-incomplete` |
| a file for another transaction | combine two spends | `pqmultisig-container-mismatch` |
| a changed amount | container amount +0.5 YEC: decode and sign | `pqmultisig-amount-mismatch` (ycashd, yewd) |
| a coin the node does not know | prevout changed | `pqmultisig-amounts-unknown` (ycashd, yewd) |
| expired | `expirydelta` 4, 5 blocks mined | `pqmultisig-expired: expiry height 191, next block 192` |
| a wallet outside the set | yewd holds the record of a 2-of-3 of other wallets' keys | `pqmultisig-no-key: this wallet has none of the keys` |
| a signature that is not the set's | one byte of a signature changed, checksum rewritten, combine | `pqmultisig-signature-invalid: rqf3…` (ycashd, yewd) |
| a locked wallet | `encryptwallet`, restart, sign | `Please enter the wallet passphrase with walletpassphrase first.`; signs after `walletpassphrase` |
| no policy record | newtx on yewd | `pqmultisig-unknown-policy` |
| k above 5 | create 6-of-6 | `pqmultisig-k-not-relayable` |
| PQ address before PQREADY | YecWallet run, `getnewaddress pq` at 105 | `post-quantum addresses need the PQREADY upgrade active at the next block` |
| multisig coinbase | `getcoinbasetemplatefor rqk…` | `a multisig address cannot receive a coinbase` |

YEW core (CL-13), on the node-made containers of this run: `core/tests/beta7_recorded.rs` reads the first step-2
`pqmultisig_newtx` (ycashd) and its first signature (yewd) from `recorded/calls.jsonl`.

```
$ cargo test -p yew-core --test beta7_recorded -- --nocapture
running 1 test
REFUSED signer twice: pqmultisig-container-malformed: its signers
REFUSED signer at another place: pqmultisig-container-malformed: its signers
REFUSED a key outside the set: pqmultisig-container-malformed: its signers
REFUSED k - 1 signatures: pqmultisig-incomplete: 1 of 2 signatures
REFUSED a foreign network: pqmultisig-container-network: it is for another network
REFUSED above the size bound: pqmultisig-container-malformed: it is too large
REFUSED a hidden extra output: pqmultisig-container-mismatch: the files are of different transactions
REFUSED a signature of another payment: pqmultisig-signature-invalid: rqf3qZceGEABDdaeMfvEdRhojYjoXMdeY1P3JGxVisSn8tu8cNL5v
test node_containers_and_the_core_refusals ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
```

The core's wrong-amount refusal needs the spent transactions from a server (`check_amounts_with`); the node's
`pqmultisig-amount-mismatch` above is the run's. The CL-12 refusals (local verification of a changed amount, output,
sequence, outpoint, an added input, an empty input first) are byte-level checks of the core's own builder in
`core/tests/shared.rs`; they read no node answer.

## Measured sizes (for the release notes, replacing §2.5's estimates)

Merges to one Falcon address, ZIP-317 conventional fee; signing time is the wallet's `execution_secs` (yewd: debug build).

| wallet | scheme | coins | bytes | fee (zat) | signing (s) |
|---|---|---:|---:|---:|---:|
| ycashd | FN-DSA-512 | 1 | 1,693 | 5,500 | 0.02 |
| ycashd | FN-DSA-512 | 10 | 2,062 | 7,000 | 0.02 |
| ycashd | FN-DSA-512 | 50 | 3,702 | 12,500 | 0.02 |
| ycashd | SLH-DSA-SHA2-128s | 1 | 8,054 | 27,000 | 0.58 |
| ycashd | SLH-DSA-SHA2-128s | 10 | 8,423 | 28,000 | 0.73 |
| ycashd | SLH-DSA-SHA2-128s | 50 | 10,063 | 33,500 | 0.63 |
| yewd | FN-DSA-512 | 1 | 1,693 | 5,500 | 0.02 |
| yewd | FN-DSA-512 | 10 | 2,062 | 7,000 | 0.11 |
| yewd | FN-DSA-512 | 50 | 3,702 | 12,500 | 0.27 |
| yewd | SLH-DSA-SHA2-128s | 1 | 8,054 | 27,000 | 0.83 |
| yewd | SLH-DSA-SHA2-128s | 10 | 8,423 | 28,000 | 1.64 |
| yewd | SLH-DSA-SHA2-128s | 50 | 10,063 | 33,500 | 5.38 |
| ycashd | Bonsai | 3 | 8,090 | 27,000 | 0.10 |
| yewd | Bonsai | 3 | 8,090 | 79,500 | 0.30 |

The kogany leg (yewd on koganyd; ycashd-2 beside it):

| wallet | scheme | coins | bytes | fee (zat) | signing (s) |
|---|---|---:|---:|---:|---:|
| yewd-kogany | FN-DSA-512 | 1 | 1,693 | 5,500 | 0.02 |
| yewd-kogany | FN-DSA-512 | 10 | 2,062 | 7,000 | 0.11 |
| yewd-kogany | FN-DSA-512 | 50 | 3,702 | 12,500 | 0.43 |
| yewd-kogany | SLH-DSA-SHA2-128s | 1 | 8,054 | 27,000 | 0.63 |
| yewd-kogany | SLH-DSA-SHA2-128s | 10 | 8,423 | 28,000 | 1.20 |
| yewd-kogany | SLH-DSA-SHA2-128s | 50 | 10,063 | 33,500 | 3.72 |
| ycashd-2 | FN-DSA-512 | 1 / 10 / 50 | 1,693 / 2,062 / 3,702 | 5,500 / 7,000 / 12,500 | 0.02 / 0.02 / 0.01 |
| ycashd-2 | SLH-DSA-SHA2-128s | 1 / 10 / 50 | 8,054 / 8,423 / 10,063 | 27,000 / 28,000 / 33,500 | 0.26 / 0.25 / 0.26 |
| yewd-kogany | Bonsai | 3 | 8,090 | 79,500 | 0.23 |
| ycashd-2 | Bonsai | 3 | 8,090 | 27,000 | 0.09 |

## Defects (owner fixes; nothing patched here)

1. **yewd, Bonsai fee (CL-18 / CL-11).** A 3-coin Bonsai merge shares one signature (8,090 bytes) but yewd charges
   79,500 zat, ycashd 27,000: yewd prices every Bonsai coin as a full input. `yew/core/src/pq.rs:181-182`
   `is_known_scheme` is schemes 1 and 2 only, and it gates sharing in `yewd/wallet/src/merge.rs:297` (coin selection)
   and `core/src/build/any_to_any.rs:245` (`shape_size_shared`).
2. **yewd, `validateaddress` of an own Bonsai key has no `pqsignatures`** (bonsai.md §4.4: `{used, limit, mode,
   exact}`; ycashd has it). `yewd/wallet/src/rpc.rs:2289` onward.
3. **ycash6, restored Bonsai count (BZ-4, low).** After a restore with one signature on the chain, the count is
   1,024, not chain + 1,024 = 1,025: the count is set when the key is first paid during the rescan
   (`src/wallet/pqbonsai.cpp:505-512`, `NotePQBonsaiKeyUsed`, chain count 0 at that block) and the later top-up skips
   it because 1,024 ≥ 1 (`:489-495`). No index is reused here (the margin covers it), but the count is not the rule's.
4. **yecwallet-dd fixture (CL-4), fixed on yecwallet-dd `b7/client-run`.** `tests/data/multisig/import.json` and
   `import-watch-only.json` lacked `found` and `searched`, which ycashd and yewd answer to `pqmultisig_import`; added
   from the recorded answers (`searched` true; `found` 1 and 0). `multisig_test`: 345 passed, 0 failed.

5. **koganyd, mempool chain limit (kogany leg step 5).** koganyd keeps at most 3 transactions of one connected group
   of unconfirmed transactions (`crates/zakurad/src/components/mempool/storage/verified_set.rs:27`
   `MAX_MEMPOOL_PACKAGE_TRANSACTIONS = 3`, upstream Zakura's value; ycashd's ancestor limit is 25). So a yewd wallet
   on koganyd makes at most 3 chained payments per block (the 4th: `64: too-long-mempool-chain`), and koganyd holds 3
   of a 6-transaction chain relayed from ycashd (it takes the block that mines all 6).
6. **YecWallet on koganyd + yewd aborts at start (scenario 7).** Its first call is `getrescaninfo`; ycashd answers
   `-32601` with HTTP 404, the pair with HTTP 200 (`{"result":null,"error":{"code":-32601,...}}`, koganyd's answer,
   forwarded by yewd; `recorded/run.log` lines `HTTP`). YecWallet takes every HTTP 200 as a success
   (`src/connection.cpp:984` `cb(parsed["result"])`, no look at `error`), and `src/connection.cpp:1025`
   `reply["rescanning"]` on that null throws `json.exception.type_error.305`: the process ends (abort, exit -6) before
   any other call (`k-s1-yewd-methods.log`, `yecwallet-k-s1.out`).

Observed, not a defect of the ycash6 release: ycash-dd (no Bonsai) rejects the first Bonsai spend
("OP_CHECKPQSIG scheme unknown or not active") and forks off; the run stops it before steps 2, 4, 6.

## YEW light seat and the rest of CL-24

- **YEW light seat (step 2y): PASS** (`recorded/yew-light/`). The YEW core had no multisig first-use height on any
  network and the app passed none (`NextBlock::of(&wallet, None)`), so every multisig call answered
  `pqmultisig-not-active`. Fixed on yew `b7/yew-multisig-heights`: `Network::pq_first_use_height` gives multisig the
  nodes' height (`max(PQREADY, pqFalconHeight, nPQFeaturesUseHeight)`: none on mainnet, 510,400 on testnet-yb-fast,
  none compiled on regtest), `Wallet::set_regtest_multisig_height` mirrors the Bonsai setter, and `NextBlock::of`
  falls back to `Wallet::multisig_first_use_height` (the app API, the web core and `yew-cli`, whose
  `--multisig-height` now goes through the setter). The multisig recipient check now reads
  `Wallet::bonsai_first_use_height`, so a told regtest Bonsai height counts there too.
  The rerun: `CL24_STEPS=2y`, seat 0 = `yew-cli` (the YEW core) syncing from lightwalletd-dd on node 0 with
  `--yellowback`; Vault at 20 and a YED attestor set (`set_create`, then every node restarted with
  `-yellowbackattestorset`), because lightwalletd-dd serves its Yellowback service, which the YEW light wallet reads,
  only then. Keys: YEW `multisig-key`, yewd and ycashd-2 `pqmultisig_newkey`; ycashd-2 creates the 2-of-3, all three
  import, 8 × 2 YEC paid in. Each of YEW, yewd and ycashd-2 builds twice, the other two sign in both orders, the
  maker combines and sends: 6 spends, all mined (`results.json` `yew_light`). YEW signs only after it compared the
  coins with the chain through lightwalletd; it refuses a container with a false amount (`pqmultisig-amount-mismatch`)
  and one whose coin is not on the chain (`pqmultisig-amounts-unknown`).
  Builds of the rerun:

  | tree | commit | binary |
  |---|---|---|
  | ycash6 `b7/batch-1` | `4b4b1a751984e08da07e7a4afbc0115baaa4a0be` | `src/ycashd` (`v6.25.0-beta6-4b4b1a751`, rpcversion 15: lightwalletd's "Yellowback service started (node rpcversion 15, network regtest)", `recorded/yew-light/lightwalletd.log`) |
  | yew `b7/yew-multisig-heights` (this branch) | its tree | `yew-cli`, `yewd`, `yewd-signer` (debug) |
  | lightwalletd-dd `upgrade/pqready` | `0ae6a6a0347948584576d8d2da9481f1669d6f9e` | `lightwalletd` (`gitCommit` in `lightwalletd.log`) |
  | kogany `b7/batch-1` | `0f168b3e355c64df129661de7edc47fe092a5d20` | not in this rerun (the kogany leg above) |

  ```bash
  CL24_STEPS=2y LWD_BIN=$BIN/lightwalletd YEW_CLI=$BIN/yew-cli YCASH6_QA=$Y6/qa/rpc-tests ZCASHD=$Y6/src/ycashd \
    YEWD_BIN_PAIR=$BIN/yewd CL24_OUT=$OUT $WORKSPACE/.venv/bin/python -u scripts/real-run/beta7/cl24_run.py \
    --tmpdir=$OUT/t --portseed=255 --nocleanup
  ```

  `core/tests/beta7_recorded.rs` `yew_light_seat` reads it: step 2y passed, 6 spends mined (two per maker); the
  containers YEW built carry no signer and the 0.25 YEC output, the core combines the two node signatures into the
  signers of the container it sent; each YEW signature of a node-built container has one signer and is in the node's
  combine whose finalize gave the mined txid; both YEW refusals are recorded.
- **CL-23f** is in x402-ycash: a payment to `rqb…` is covered at the checker level
  (`packages/ycash/src/exact/facilitator/verify.ts`; x402-ycash #36, #39, #40, on the node's Bonsai vectors at ycash6
  55f5f42b8). Its devnet suite (`scripts/devnet.sh up 6 <seed>`, then `npm run test:devnet`) needs a Vault devnet with
  the YED attestor set, which this regtest run does not start.
- The fixtures of CL-7 and CL-4 are kept; the recorded answers are in `recorded/` and in yecwallet-dd
  `contrib/beta7-regtest/recorded/`, and featuregate_test reads the scenario 1 to 3 answers of both node lines.
