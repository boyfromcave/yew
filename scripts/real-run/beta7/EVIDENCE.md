<!-- Copyright (c) 2026 The Ycash developers -->
<!-- Distributed under the MIT software license, see the accompanying -->
<!-- file LICENSE or https://www.opensource.org/licenses/mit-license.php . -->

# CL-24 evidence: the joining run on real nodes, ycash6 half (2026-12-26)

Plan: workspace `docs/plans/beta7/sections/clients.md` CL-24. The kogany half is still to run (TODO-RUN below).

## Builds

| tree | commit | binary |
|---|---|---|
| ycash6 `b7/batch-1` | `21bf6d11f9a722c605634cd87b9949d5910278a8` | `src/ycashd` (`v6.25.0-beta6-21bf6d11f`; the version is bumped at the release) |
| ycash-dd `b7/batch-1` | `bb3b2ac679cee6c3383c1215feefc1a6f3331cf4` | `src/ycashd` (`v4.5.0-bb3b2ac67`) |
| yew `b7/batch-1` | `ee60e0f413ac5b53c5e7e4abefec4e17bec5802a` | `yewd/target/debug/{yewd,yewd-signer}` (a debug build: its signing times are upper bounds) |
| yecwallet-dd `b7/batch-1` | `55973c0cd321407467cd2aed2b9a4d36fd886246` | `build/bin/yecwallet.app`, `build/bin/multisig_live_test` (Debug) |
| lightwalletd-dd `upgrade/pqready` (CL-22 merged, #33) | `0ae6a6a0347948584576d8d2da9481f1669d6f9e` | `lightwalletd` |

## Commands

```bash
# the yewd run (steps 1 to 4, 6; step 5's sends)
LWD_BIN=$SCRATCH/bin/lightwalletd DD_BIN=$YDD/src/ycashd YCASH6_QA=$Y6/qa/rpc-tests ZCASHD=$Y6/src/ycashd \
  YEWD_BIN_PAIR=$YEW/yewd/target/debug/yewd CL24_OUT=$SCRATCH/run7 \
  $WORKSPACE/.venv/bin/python scripts/real-run/beta7/cl24_run.py --tmpdir=$SCRATCH/run7/t --portseed=241 --nocleanup
# YecWallet (step 5, the design scenarios)
OUT=$SCRATCH/ywl-run YCASHD=$Y6/src/ycashd YECWALLET=build/bin/yecwallet.app/Contents/MacOS/yecwallet \
  MULTISIG_LIVE_TEST=build/bin/multisig_live_test python3 contrib/beta7-regtest/run.py      # in yecwallet-dd
# CL-18: ycashd_rpc.json recorded again from this ycashd, full run then --forwarded, into a copy
YCASH6_QA=$Y6/qa/rpc-tests ZCASHD=$Y6/src/ycashd python yewd/qa/gen_ycashd_rpc_table.py --out=$SCRATCH/new.json ...
```

Every call and its answer, refusals included: `recorded/calls.jsonl` (yewd run), `recorded/run.log`; YecWallet's in
yecwallet-dd `contrib/beta7-regtest/recorded/`. Regtest: PQREADY 5, Falcon 5, Bonsai 130, first use 150,
`-pqmultisigforms`. Nodes: ycashd-0 miner (`-txindex -insightexplorer`), yewd (ycash6 `-disablewallet` + yewd),
ycashd-2 (the YecWallet node), ycash-dd, ycashd-4 (restore, from the vector phrase).

## Steps

| step | result | what ran |
|---|---|---|
| 1 N-1, N-4 | PASS | `pqfeatures` before and from H_U identical on ycashd-0, yewd, ycashd-2; same shape as every fixture answer of yew `core/tests/fixtures/beta7_blockchaininfo.json` and yecwallet `tests/data/blockchaininfo/beta7-regtest-*.json`. ycash-dd answers `sharedsignatures` and `multisig`, no `bonsai`. The ten `pqmultisig_*` answers of ycashd and yewd have the same keys; against yecwallet `tests/data/multisig/*.json` one difference, fixed: defect 4 |
| 2 2-of-3 | PASS (ycashd and yewd seats) | each of ycashd-0, yewd, ycashd-2 builds, the other two sign in both orders, combine, finalize: 6 spends mined. The YEW light seat is taken by ycashd-0: TODO-RUN below |
| 3 shared signatures | PASS | 1, 10, 50 coins, both schemes, yewd and ycashd: one full signature each, mined by ycashd-0 and in the tip block of yewd, ycashd-2 and ycash-dd. yewd's size and fee equal ycashd's in all 6 cells (CL-18) |
| 4 Bonsai | FAIL (defects 1 to 3, with fix agents) | ycashd receive, spend (one signature, count 1) and restore from the phrase pass; yewd receives and spends, but defects 1 and 2; restore count: defect 3. The half-limit warning needs a test limit (`CPQBonsaiCounters` `limitForTests`): not reachable on a node; the limit is shown (`pqsignatures.limit` 2,097,152) |
| 5 scenarios, quick sends | PASS (1, 2, 3, 4, 6) | six `sendtoaddress` each on ycashd-0, yewd, ycashd-2, ycash-dd, one block. YecWallet scenarios 1, 2, 3, 4, 6: 42 checks pass, `multisig_live_test` 3/3 against this ycashd. Scenario 5 (fast-testnet profile) is not a regtest scenario; 7 is the kogany leg |
| 6 node half | PASS for CL-13/19 node side, CL-18 (shared), CL-22, CL-23e; CL-23f in x402-ycash | CL-23e: `getcoinbasetemplatefor` pays `rqb…`, refuses `rqk…` ("a multisig address cannot receive a coinbase"). N-2 / CL-22: `getaddressutxos`/`getaddresstxids`/`getaddressbalance` and lightwalletd `GetAddressUtxos`/`GetTaddressTxids` answer for `rqk…` (8 utxos, 14 txids) and `rqb…` (0, 4), the same counts as the node. `ycashd_rpc.json` recorded again: identical to yew's file |

### Refusals exercised

Node side, on ycashd and yewd (`recorded/run.log`, lines `REFUSED`):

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

Observed, not a defect of the ycash6 release: ycash-dd (no Bonsai) rejects the first Bonsai spend
("OP_CHECKPQSIG scheme unknown or not active") and forks off; the run stops it before steps 2, 4, 6.

## TODO-RUN

- **kogany leg** (after kogany's batch merges and the Zakura sync): the same run with the yewd pair on koganyd
  (`YEWD_KOGANY`), steps 1 to 6, step 3's blocks accepted by kogany, YecWallet scenario 7.
- **YEW light seat** of step 2: the core leg (`yew_real_light.py`,
  `core/tests/real_run.rs`) against lightwalletd-dd, and `pq_multisig_spends.json` replayed through it.
- **CL-23f** is outside this repository. x402-ycash covers a payment to `rqb…` at the checker level
  (`packages/ycash/src/exact/facilitator/verify.ts`; x402-ycash #36, #39, #40, on the node's Bonsai vectors at ycash6
  55f5f42b8). Its regtest suite (`scripts/devnet.sh up 6 <seed>`, then `npm run test:devnet`) needs a Vault devnet
  with the YED attestor set; the settlement at `rqb…` is to run there, in x402-ycash.
- The fixtures of CL-7 and CL-4 are not replaced in this change (new files only); the recorded answers are in
  `recorded/` and in yecwallet-dd `contrib/beta7-regtest/recorded/`.
