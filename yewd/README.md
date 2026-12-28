# yewd — the YEW core as a daemon

`yewd` is a wallet process that sits in front of a **wallet-less node** — kogany (the Ycash
developers' Zakura fork), or ycash6 started with `-disablewallet` — and answers the ycashd
wallet RPCs by name and JSON shape. The pair is a Ycash node with a wallet, with no ycashd wallet
involved. It is the third shell on the YEW core, beside `app/` (Flutter) and `web/` (browser), and
a **client** of the node: it reaches it only through public RPC (later also the gRPC indexer
streams and lightwalletd-dd), and never needs a node change.

Plan: [`docs/plans/yewd-plan.md`](../docs/plans/yewd-plan.md), which points into the workspace's
kogany plan (`docs/plans/kogany/kogany-yellowback-plan.md` §3b, §4.3, §5; decisions K-20, K-22–K-26).

**State: S4, the façade complete** (S3: the roles; S2: the builders and the signer boundary; S1:
the wallet; S0: the shell). Every wallet RPC of the façade's table is served — `yewd-wallet/src/rpc.rs`
`all_served()`: **47 of the 47** (all 22 R5 `set_*`/`vault_*`, all 25 R6 `yed_*`), R7's
`z_importpqkey`, and **34 of the 34** of the K-25 stock set (with the two reads K-25 gained when it was
amended for beta2, 2026-11-11: `z_gettotalbalance`, `listaddresses`) — and the three raw helpers
(`createrawtransaction`, `decoderawtransaction`, `decodescript`) are answered by the façade itself.
Arity is ycashd's (`-32602` "Not enough|Too many parameters for method …" with the help text,
`facade/src/ycashd_rpc.json`, generated from a plain ycash6 wallet node by `qa/gen_ycashd_rpc_table.py`:
regenerated from the release's ycashd, never edited by hand, by a full run and then a `--forwarded`
run, since the full run rewrites the file without the forwarded section; `qa/s6_gaps.py --checks
help_text` compares yewd's answers with ycashd's),
`help <method>` is ycashd's text and the `help` listing holds ycashd's lines for these methods in
ycashd's categories. S4 added the wallet encryption (the seed and the imported keys sealed in the
signer), the dumps and their imports (written and read by the signer), `backupwallet` and its restore
(`-wallet`), `z_sendmany` and its operations with **the Sapling build in the signer** (the façade keeps the
notes and computes their Merkle paths from the node's tree state; the signer proves and signs), the same
Sapling build inside the YED builders (a mint funded from a Sapling address, a redemption or a bond
withdrawal paying one), the armed attestation layer's wallet facts (the AFEE-W attestor payee, the
claim notice, `canNotice`), and the backend-exit watch (H6). Beta3 closed the gaps the parity suite
found against ycashd's wallet: `z_mergetoaddress`, `getunconfirmedbalance`, the watch-only imports
(`importaddress`, `importpubkey`) and the reads that include watch-only entries, vault coin locks
released on every path, the vault funding change listed, ycashd's help texts, and ycashd's fee for
each send shape (the method table below).

## Running yewd beside koganyd

koganyd has no wallet; yewd is its wallet. Together they answer ycashd's RPCs: yewd serves the
wallet methods itself and forwards every other call to koganyd. yewd listens where ycashd would
(8832 on mainnet, 18832 on the fast testnet), so tools written for ycashd, `ycash-cli` included,
talk to yewd unchanged, and koganyd's own RPC moves to another loopback port. One yewd serves one
node and one wallet.

1. **Build** (the Rust version is pinned by `rust-toolchain.toml`):

   ```sh
   git clone https://github.com/boyfromcave/yew && cd yew
   cargo build --release --locked --manifest-path yewd/Cargo.toml   # yewd/target/release/{yewd,yewd-signer}
   ```

   Keep `yewd-signer` beside `yewd` (or name it with `-signerbin`): yewd starts it as its child,
   and it alone holds the seed.
   If `CARGO_TARGET_DIR` is set on your machine, point it at a directory used by this
   repository alone for these builds (`CARGO_TARGET_DIR=$PWD/yewd/target`): a target directory
   shared with other workspaces can mix their artefacts and fail the release build with a
   spurious "two different versions of crate `sapling_crypto`".
2. **Configure koganyd** with its RPC on another loopback port and its cookie (on by default) in a
   directory you name. For the fast testnet, beside your `[network]` section:

   ```toml
   [rpc]
   listen_addr = "127.0.0.1:18831"
   cookie_dir = "/home/me/.cache/kogany/rpc"
   # optional: lets koganyd's chain-tip and mempool streams wake the wallet at once
   indexer_listen_addr = "127.0.0.1:18230"
   ```

   On mainnet use, for example, `127.0.0.1:8831`. Keep cookie authentication on: without it,
   koganyd serves only a restricted method set on mainnet and testnet.
3. **Sapling parameters.** A send with a Sapling source or recipient is proved by the signer with
   the files ycashd uses (`~/.zcash-params`; `~/Library/Application Support/ZcashParams` on
   macOS), or the directory `-paramsdir` names. Transparent and post-quantum sends do not need them.
4. **Start both:**

   ```sh
   koganyd -c testnet.toml start
   yewd -testnet -backendrpcport=18831 -backendrpccookiefile=/home/me/.cache/kogany/rpc/.cookie \
        -backendindexer=127.0.0.1:18230
   ycash-cli -testnet -datadir=$HOME/.yewd getwalletinfo
   ```

   yewd answers `-28` (ycashd's warm-up code) until koganyd answers, so the order does not matter.
   The wallet is created at the first start in `~/.yewd/testnet-yb-fast/` (`~/.yewd/` on mainnet);
   `-datadir` moves it. To restore instead, start a new data directory once with
   `-mnemonicfile=<file>` (a yewd or YEW phrase; see "Restore from the recovery phrase"): the
   restore stays open, and balances are incomplete, until koganyd has synced (or, on a chain no
   block extends, is at its header tip) and the scan has reached its tip
   (`getwalletinfo.restore_in_progress`).
5. **Back up** with `backupwallet` (or `z_exportwallet`, with `-exportdir`), and keep the recovery
   phrase (`z_exportwallet` writes it). On an encrypted wallet every key export (`dumpprivkey`,
   `z_exportwallet`, `backupwallet`) takes the wallet passphrase again as its last argument, for
   that one call: the signer verifies it and keeps nothing, and an unlock does not stand in for it. Watched scripts are not derived from the phrase: after a
   restore from it, import them again.
6. **Mining to the wallet** (optional): `yewd -initwallet` creates the wallet and prints its
   coinbase address, a transparent one; give it to koganyd as `mining.miner_address`. That holds
   only below step 2 of the post-quantum coinbase rule (fast testnet: 535,072; mainnet and the
   slow testnet have no heights). From step 2 a coinbase pays post-quantum addresses only: take
   the address from `getnewaddress pq` on the running pair instead ("Coinbase (H8)", below). Where
   Yellowback is live, quote
   the price with `yed_setquote` through yewd (koganyd's README, "Mining: quote the price").

Everything else, from the options to the wallet's limits, is below. From `v1.9.0-ycash.beta7`
each koganyd release carries yewd's binaries: `yewd_<tag>_<platform>.tar.gz` for linux-x86_64,
linux-aarch64 and macos-aarch64 (`yewd`, `yewd-signer`, `README.txt`, `LICENSE`), listed in that
release's `SHA256SUMS`. The macOS binaries are not signed by Apple; the tarball's `README.txt` gives
the quarantine step. Step 1 builds the same from source.

## Moving from ycashd 4.5.0

koganyd and its wallet, yewd, replace a ycashd 4.5.0 node and its `wallet.dat`. The steps:

1. **Back up `wallet.dat`.** Stop ycashd 4.5.0 and copy the file somewhere safe.
2. **Get the chain.** koganyd cannot open a 4.5.0 data directory. Start it on a new directory and
   sync from genesis, or restore the signed snapshot (kogany's `doc/mainnet-restore.md`).
3. **Transparent keys.** In 4.5.0, run `z_exportwallet "<name>"` (it writes to `-exportdir`). Then,
   in yewd, run `importwallet "<path>"` for the whole file, or `importprivkey "<WIF>"` per key
   (`dumpprivkey` in 4.5.0 shows one). The transparent addresses and their funds appear in yewd.
4. **Sapling funds.** yewd cannot import 4.5.0 Sapling keys yet: `importwallet` skips them. While
   4.5.0 still runs, create a Sapling address in yewd (`z_getnewaddress sapling`) and send the
   Sapling funds to it from 4.5.0 (`z_sendmany`).
5. **No recovery phrase.** A 4.5.0 wallet has no recovery phrase; the backup of step 1 and the
   export of step 3 are the only copies of its keys. yewd has its own phrase: write it down.

## Layout

```
yewd/
├── Cargo.toml     its own Cargo workspace (as web/core-wasm): the server's dependencies stay out of
│                  the root Cargo.lock and scripts/check-deps.sh; yew-core by path (../core)
├── Cargo.lock     started as a copy of the root lock: the shared graph resolves to the core's versions
├── PIN            the ycash6 and kogany commits the CI legs pull
├── facade/        crate yewd-facade, binary `yewd`: JSON-RPC server, method table, forwarding
├── wallet/        crate yewd-wallet: wallet state, sync and builders on yew-core (S1, S2)
├── signer/        crate yewd-signer, binary `yewd-signer`: the seed and the public bundle (S1); the
│                  Unix-socket server, the signing policy, the sign-once records (S2)
├── proto/         crate yewd-proto: the protocol (version 2): requests, responses, key references, the
│                  preview both ends compute, the YV act codec and the set messages, the socket client
├── qa/s1_wallet_reads.py   the S1 exit gate on ycash6's functional framework (below)
├── qa/s2_wallet_builders.py   the S2 exit gate: every build RPC on yewd beside the same request on ycashd
├── qa/s3_roles.py   the S3 exit gate: the role scripts with their role nodes as pairs, and the roles stage
├── qa/ycashd_pair.py   a stand-in `ycashd` that starts the pair (for tools that start their own node: Hawkeye's tests)
├── qa/s4_contract.py   the S4 exit gate's contract legs: ycash6's two contract suites, unchanged, every node a pair
├── qa/s4_facade.py   the S4 exit gate's façade leg: arity, help, errors, raw helpers and the stock RPCs against ycashd
├── qa/gen_ycashd_rpc_table.py   regenerates facade/src/ycashd_rpc.json (ycashd's help texts and arity) from a ycash6 node
└── scripts/check-yewd.sh   the CI unit leg: naming/attribution greps, fmt, clippy, tests
```

Build and test (the root workspace, the app and the web builds are untouched):

```bash
cargo build --manifest-path yewd/Cargo.toml
yewd/scripts/check-yewd.sh
# with a backend: the regtest round trip (facade/tests/regtest.rs)
YEWD_TEST_YCASHD=/path/to/ycashd YEWD_TEST_REQUIRE_BACKEND=1 cargo test --manifest-path yewd/Cargo.toml --test regtest
# the S1 exit gate on ycash6's functional framework (ycash6 vaults/kogany-compat: the YEWD_BIN harness)
YCASH6_QA=<ycash6>/qa/rpc-tests ZCASHD=<ycash6>/src/ycashd YEWD_BIN=<target>/debug/yewd \
  <workspace>/.venv/bin/python yewd/qa/s1_wallet_reads.py --tmpdir=<dir>
# the S2 exit gate: every build RPC through yewd, each beside the same request on a plain ycashd
YCASH6_QA=<ycash6>/qa/rpc-tests ZCASHD=<ycash6>/src/ycashd YEWD_BIN=<target>/debug/yewd \
  <workspace>/.venv/bin/python yewd/qa/s2_wallet_builders.py --tmpdir=<dir> --portseed=<n>
# the S3 exit gate: a role script with its role nodes as pairs, or the roles stage
YCASH6_QA=... ZCASHD=... YEWD_BIN=... <workspace>/.venv/bin/python yewd/qa/s3_roles.py --stage=attest_wallet|roles|attest_bond|attest_agent|cancel_agent --tmpdir=<dir> --portseed=<n>
# Hawkeye's regtest test against the pair (unchanged test; the node is the stand-in)
ZCASHD=... YEWD_BIN=... HAWKEYE_REGTEST_YCASHD=yewd/qa/ycashd_pair.py cargo test -p hawkeye --test regtest_self_signing
# the S4 exit gate: the contract suites unchanged with every node a pair; the façade leg against ycashd
YCASH6_QA=... ZCASHD=... YEWD_BIN=... <workspace>/.venv/bin/python yewd/qa/s4_contract.py --suite=vault|yellowback --tmpdir=<dir> --portseed=<n>
YCASH6_QA=... ZCASHD=... YEWD_BIN=... <workspace>/.venv/bin/python yewd/qa/s4_facade.py --tmpdir=<dir> --portseed=<n>
# any other ycash6 script with every node a pair (a probe ahead of S5's gate)
YCASH6_QA=... ZCASHD=... YEWD_BIN=... <workspace>/.venv/bin/python yewd/qa/s4_contract.py --script=yellowback_sapling --tmpdir=<dir> --portseed=<n>
# the S6 gap checks: a plain ycashd column, then yewd, then the pair column (YEWD_KOGANY=<koganyd>);
# a plain ycashd peer with only Overwinter and Sapling set cannot be paired with koganyd on regtest
# (koganyd puts Blossom, Heartwood and Canopy at the Sapling height): s6 gives every node all of them at 1
YCASH6_QA=... ZCASHD=... [YEWD_BIN=... [YEWD_KOGANY=...]] <workspace>/.venv/bin/python yewd/qa/s6_gaps.py --tmpdir=<dir> --portseed=<n>
# Sapling no-deposit (getblockchaininfo.saplingNoDeposit): the wallet's refusals at the call from W and
# the Sapling sends that stay open, a plain ycashd column then yewd; needs a ycash6 with the rule (#227)
YCASH6_QA=... ZCASHD=... [YEWD_BIN=...] YUGEN_LEAFVERIFY=<yugen-leafverify> <workspace>/.venv/bin/python yewd/qa/yewd_sapling_no_deposit.py --tmpdir=<dir> --portseed=<n>
# the pinned PQ wallet vectors from kogany (else yew's byte-identical copy is replayed)
YEWD_PQ_WALLET_VECTORS=<kogany>/testdata/yellowback/pq_wallet_vectors.json cargo test --manifest-path yewd/Cargo.toml -p yewd-signer
```

## The method table

`facade/src/methods.rs` lists every ycashd wallet RPC; a listed method is **never forwarded**, so
a backend that has a wallet of its own cannot answer for this one. Anything not listed is a node
RPC and goes to the backend unchanged (the request bytes out, the reply bytes back: amounts keep
the node's decimal text).

| Class | Methods | S1 answer |
|---|---|---|
| Wallet, R5 vault | the 22 `set_*` / `vault_*` wallet RPCs (ycash6 `src/rpc/vault.cpp`) | served (`wallet/src/vaultrpc.rs`; S1 reads, S2 builders) |
| Wallet, R6 YED | the 25 `yed_*` wallet RPCs (ycash6 `src/rpc/yellowbackwallet.cpp`) | served (`wallet/src/{rpc,yed,mint,claim,attest,armed,zfund}.rs`) |
| Wallet, R7 | `z_importpqkey` | served (`wallet/src/admin.rs`; the key in the signer) |
| Wallet, K-25 stock | the 30 the Yellowback scripts call, and the 4 only the roles call | served: the reads (S1), the sends and `signrawtransaction` (S2), `signmessage`/`importprivkey`/`dumpprivkey` (S3); S4's `addmultisigaddress`, `backupwallet`, `encryptwallet`, `walletpassphrase`, `walletlock`, `settxfee`, `importwallet`, `z_exportwallet`, `z_importwallet`, `z_getnewdiversifiedaddress`, `z_listreceivedbyaddress` (`wallet/src/admin.rs`), `z_sendmany`, `z_getoperationstatus`, `z_getoperationresult`, `z_listoperationids` (`wallet/src/zsend.rs`); the forwarded node RPC `sendrawtransaction` keeps ycashd's H7 wallet guard first (`allowyedburn`) |
| Wallet, K-25 amended for beta2 (2026-11-11) | `z_gettotalbalance`, `listaddresses`: the balance and the addresses by type (ECC, post-quantum by scheme, Sapling), read-only | served (`wallet/src/bytype.rs`); ycash-dd v4.5.0 has no `listaddresses`, ycash6's is the reference |
| Wallet, `z_mergetoaddress` (beta3 item 14) | merges ECC, post-quantum (its own coins, beta2 D-6) and Sapling sources into one ECC, post-quantum (Bonsai included), Falcon multisig or Sapling output, by ycashd's limits, fee rule and errors; P2SH coins are not merged (the signer has no multisig path): a named P2SH source is refused (`-8`, saying so) and `ANY_TADDR` leaves P2SH coins out, where ycashd merges both | served (`wallet/src/merge.rs`) |
| Wallet, K-25 amended for beta3 (item 14) | `getunconfirmedbalance` (`getwalletinfo`'s `unconfirmed_balance`); `z_getnewaccount`, `z_getaddressforaccount`, `z_listaccounts`, `z_getbalanceforaccount`, refused `-8` as ycashd refuses them while NU5 is not active (it has no activation height on Ycash). yewd refuses them unconditionally: ycashd would serve them once NU5 were active, which Ycash never schedules; a Ycash release that did would need these served | served (`wallet/src/bytype.rs`) |
| Wallet, watch-only (beta3 item 14) | `importaddress` (an ECC P2PKH or P2SH address, a post-quantum address, or a script in hex; with `p2sh`, a redeem script and its P2SH) and `importpubkey`, by ycashd's arguments and refusals. A watched script's coins are followed but never spent, never change and never a vault or YED coin of the wallet; they count in `getbalance`, `z_gettotalbalance`, `listtransactions`, `gettransaction` and `listreceivedbyaddress` only with `includeWatchonly` (rows marked `involvesWatchonly`), and `listunspent` lists them `spendable: false`; `validateaddress` says `iswatchonly`, `listaddresses` lists them under `imported_watchonly`. A rescan (the default) reads the whole chain from genesis over RPC, as ycashd rescans from genesis: on mainnet that is hours, so give `rescan=false` to every import but the last, as ycashd users do. Its side effects: the wallet's birthday becomes 0 for good (a later `-rescan`, or a reorganisation deeper than the kept window, also reads from genesis); every wallet transaction goes back to the mempool view until the scan reaches its block again, so while it runs, or after it is cut off, confirmed balances read low; every wallet RPC (and `getinfo`'s wallet fields) waits on the wallet for the whole call, as ycashd's wallet lock makes its wallet RPCs wait, while the node RPCs the façade forwards still answer. The import writes the pending rescan before the scan starts, and the scan writes its progress every 2,000 blocks or 30 seconds: after a restart, or a call cut off, the next sync (the background one, or the next wallet call) resumes there and the balances are right again once it reaches the tip. A held key wins over a watch (ycashd's `IsMineInner`): when the wallet derives or imports the key of a watched address, that address's coins become the wallet's own. Watched scripts are kept in `wallet.json` (a restart and `backupwallet` keep them); like ycashd's, they are not in a `z_exportwallet` file and not derivable from the recovery phrase, so a restore from either needs them imported again. Not served: `z_importviewingkey` / `z_exportviewingkey` (watch-only Sapling), `listsinceblock` | served (`wallet/src/watch.rs`) |
| Out of scope | the rest of ycashd's wallet table (26: `z_shieldcoinbase`, …) | `-32601` "yewd: not served"; except `z_shieldcoinbase` from a post-quantum address, served since beta4 (`wallet/src/shield.rs`, "Recovering a mining reward paid to a YEW address") |
| Local | `createrawtransaction`, `decoderawtransaction`, `decodescript` | answered by the façade (`wallet/src/raw.rs`: ycashd's `TxToJSON`, `ScriptToAsmStr`, `Solver`); a refusal takes the backend's words when it has the helper (the C++ deserializer's texts), ours when it lacks it (kogany) |
| Augmented | `getinfo`, `validateaddress`, `z_validateaddress`, `set_getinfo`, `vault_list`, `yed_gettxinfo`, `yed_getinfo` | forwarded, then the wallet adds its fields (`balance`, `paytxfee`, `unlocked_until`…, `ismine`…, a known redeem script's `script`/`hex`/`addresses`/`sigsrequired`, `memberlist[].wallet`, the `wallet` column and the `mine` filter of `vault_list`, `yed_getinfo`'s `lockedOutputs`/`protectedByIndex`). `z_validateaddress` is answered by yewd itself: a ycash6 `-disablewallet` backend before `eac62c942` stops on it; a post-quantum address (`sqf…`/`sqs…`, `tqf…`/`tqs…`, `rqf…`/`rqs…`) answers `address_type` "pq", `ismine`, `pqscheme`, `pqschemename`, `pqkeyhash`, as ycashd since beta2 audit L-4 (ycash6 6f770db7f, ycash-dd 7d6451251) |
| Own | `help` (the backend's listing with ycashd's lines for the façade's methods merged in), `stop`, and yewd's own `clearunknownsubmission "txid"` (not a ycashd method; see "A submission's answer lost") | served |
| everything else | node RPCs | forwarded |

Arity: every wallet and local method is checked as ycash6's RPC table checks it, before the handler
(`-32602`, the help text after a blank line; `walletlock`/`walletpassphrase` only on an encrypted
wallet, as ycashd). A locked encrypted wallet refuses every method that signs, draws a key or reads a
secret with `-13` "Error: Please enter the wallet passphrase with walletpassphrase first."
(`wallet/src/admin.rs` `NEEDS_UNLOCK`).

HTTP conventions are ycashd's (`src/httprpc.cpp`): POST only (405 otherwise), Basic auth (401 with
`WWW-Authenticate: Basic realm="jsonrpc"`, 250 ms delay on a wrong password), 403 for a peer
outside `-rpcallowip`, JSON-RPC 1.0 replies `{"result","error","id"}` with HTTP 404 for `-32601`,
400 for `-32600`, 500 for other errors, 200 for a batch. While the backend cannot be reached (not
started, or its cookie not written yet) a forwarded call answers `-28` (ycashd's warm-up code), so a
harness's "wait for RPC" loop waits for the pair (hazard H5).

## Command line

ycashd-style options: `-name=value`, `-name` (= 1), `-noname` (= 0); `--name` is accepted too.
The configuration file holds the same names as `name=value` lines (`#` comments); the command line
wins. Options yewd does not use are **reported on stderr and ignored**, so a harness can pass
ycashd's wallet arguments (`-keypool`, `-exportdir`, …) and a ycashd-format `ycash.conf`
(`port=`, `showmetrics=`, `listenonion=` are ignored) unchanged.

| Option | Default | Meaning |
|---|---|---|
| `-datadir=<dir>` | `~/.yewd` | data directory |
| `-conf=<file>` | `<datadir>/yewd.conf` (optional) | configuration file; relative to `-datadir`; a named file must exist |
| `-regtest` / `-testnet` | mainnet | picks the default `-rpcport` and the cookie subdirectory (`regtest/`, `testnet-yb-fast/`, ycashd's name); on regtest the upgrade heights are the backend's (`getblockchaininfo.upgrades`, so a Canopy above height 1 is followed: pre-ZIP-212 notes before it; a transaction with a post-quantum input or a mint carrier, built only from the vault upgrade on, assumes Canopy before the vault upgrade, as on every real network), mainnet and testnet use the compiled ones |
| `-testnetprofile=<profile>` | `fast` | with `-testnet` only, as ycashd's: `fast` (testnet-yb-fast: Vault at 510,400, the YED fast column) is the one profile yewd signs for; `slow` and `legacy` (shadow forks of mainnet under their own branch ids, for which librustzcash6 has no consensus parameters) are refused. The backend must report the same profile (`getblockchaininfo.testnetprofile`) and Vault height, or wallet calls fail. A `<datadir>/testnet/` of an older yewd stops the start until it is moved to `testnet-yb-fast/`. On testnet the signer's Sapling builds (a Sapling source or recipient) use librustzcash6's `TEST_NETWORK`, which is testnet-yb-fast; a build is refused only if those heights ever differ from the node's (`check_light_params`) |
| `-rpcbind=<ip>[:port]` | `127.0.0.1` | listen address, repeatable |
| `-rpcport=<port>` | 8832; 18832 on testnet and regtest | listen port (ycashd's defaults: the façade stands where ycashd stood) |
| `-rpcuser=<u>` `-rpcpassword=<p>` | — | client credentials; without `-rpcpassword`, cookie authentication. **Put a password in `yewd.conf` (mode 0600), not on the command line**: a process's arguments can be read by other processes (the Yugen engine runs as yewd's user). Given there, yewd erases it from its own argument area at once and warns (decision record Y-W13 §5.9, M2) |
| `-rpccookiefile=<file>` | `<datadir>/<net>/.cookie` | the cookie yewd writes (`__cookie__:<64 hex>`, mode 0600) and removes at exit; so `ycash-cli -datadir=<datadir>` finds it |
| `-rpcallowip=<ip\|ip/n\|ip/mask>` | loopback only | allowed client subnets, repeatable; loopback is always allowed |
| `-backendrpcconnect=<ip>` | `127.0.0.1` | the node's RPC address |
| `-backendrpcport=<port>` | **required** | the node's RPC port |
| `-backendrpccookiefile=<file>` | — | the node's `.cookie`; re-read when the node refuses it, so a node restart is followed: after a 401 (ycashd), or after a connection the node closed unanswered while the file on disk changed (koganyd up to beta3 answers a stale cookie that way; yewd up to beta3 then failed every call with "connection closed before message completed" until it was restarted itself) |
| `-backendrpcuser=<u>` `-backendrpcpassword=<p>` | — | instead of the cookie (one of the two is required); the password as `-rpcpassword`'s: in `yewd.conf`, or prefer the cookie |
| `-stopbackend` | off | `stop` also sends `stop` to the node (the harness bundle: the pair is one node, H6) |
| `-signer=<socket>` | — | a signer someone else runs (`yewd-signer serve`): its Unix socket; without it yewd starts its own |
| `-signerbin=<file>` | `yewd-signer` beside `yewd` | the signer binary yewd runs: `init` (and `public` for `-initwallet`), then `serve -watchstdin` |
| `-signerdir=<dir>` | `<datadir>/<net>/signer` | the directory of the signer yewd starts (it need not be inside yewd's tree; the `wallet.dat` stand-in is then off) |
| `-yugenwrap=<command>` | — | run the Yugen engine under this command, split at spaces (a sandbox launcher; "The signer's trust model", `docs/isolation/`) |
| `-yugensandbox=0\|1` | 1 on macOS, 0 elsewhere | run the Yugen engine under yewd's built-in sandbox (macOS `sandbox-exec` with `docs/isolation/yewd-yugen.sb`, an allow-list: the system's libraries, the engine's binary and directory, the mailbox hosts' TCP ports, nothing else); a `-yugenwrap` launcher replaces it; where it cannot be applied the engine is not run. Without a sandbox or a launcher, payments that wait for the mailbox hosts are refused |
| `-yugentimeout=<s>` | 1800 | the longest one Yugen engine run may take; a run past it, or one that writes more than 64 MiB of answer, is stopped with every process under it (its provers) and answers an error; a chain scan keeps its progress every 500 blocks, so the next call goes on |
| `-yugenbundler=<url>[,<url>]` | none | the Yugen bundlers (decision record yugen-bundler-first, ycash6 `doc/yugen-bundler-first.md`): every Yugen transfer (the engine) and deposit (yewd, its inputs signed over `dep_sighash`, spec §15.5) goes to the first bundler that takes it (`submittransfer`, route `leaf` or `deposit`); `https://`, or `http://` to a loopback address; credentials in the URL's user part, and then only in `yewd.conf` or the environment variable `YEWD_YUGEN_BUNDLERS` (same form; used when neither the command line nor `yewd.conf` names one): a URL with credentials on yewd's command line is refused, since `ps` shows it to every local user. yewd hands the list to the engine in `YEWD_YUGEN_BUNDLERS`, never on its command line (the engine refuses `-yugenbundler`). A deposit a bundler accepted answers `txid: null` with `submit_route: "deposit"`, `bundler`, `nf1` and `fallback_leaf_txid` (the leaf broadcast only if the bundler fails); `yugen_depositstatus <nf1>` then gives the bundle's txid once mined (or the leaf's, after the fallback). A verdict (`bad-proof`, `spent`, …) is final, unless an earlier bundler of the list gave no answer and may hold the transfer: it is then followed until it is mined or past its expiry; when every bundler is out of reach or busy, the leaf goes to the node (`leaf-fallback`, logged). Unset: leaves, as before. The bundlers' ports join the engine sandbox's allow-list |
| `-yugenbundlerwait=<blocks>` | 8 | blocks a bundler has to get an accepted transfer or deposit mined; past them (or when the bundler drops it) the leaf goes to the node once, while its anchor window allows |
| `-walletpoll=<ms>` | 1000 | how often the wallet follows the node between calls (the poll fallback); 0 = only at calls (every wallet RPC syncs first anyway: the barrier, H1) |
| `-initwallet` | | create the wallet (the seed in `<datadir>/<net>/signer/`, birthday 0), print `{"mineaddress": "<s…>"}` (a transparent address, mined to only below step 2 of the post-quantum coinbase rule) and exit; needs no backend (H8, below) |
| `-exportdir=<dir>` | — | where `z_exportwallet` and `backupwallet` write (ycashd's) |
| `-paytxfee=<amt>` | 0 | the legacy fee rate `settxfee` sets (YEC per 1000 bytes; reported, as ycashd's `payTxFee`) |
| `-developerencryptwallet=0` | (allowed) | refuse `encryptwallet` (`-16 "Error: wallet encryption is disabled."`); yewd allows it otherwise, F-S4-3 |
| `-wallet=<file>` | `wallet.dat` | a `backupwallet` file in `<datadir>/<net>/` (or absolute) restored once at the first wallet call |
| `-rescan` | off | read the chain again from the wallet's birthday at open |
| `-salvagewallet` | off | a restored backup carries the sign-once restore marker (07/NEW-1) |
| `-mnemonicfile=<file>` | — | ycashd's seed-only restore: a **new** wallet takes its seed from the recovery phrase in `<file>` (the phrase on one line, or a `z_exportwallet` file's `recovery_phrase=` line), read by the signer itself; birthday 0 (a scan from genesis, with the re-pass below) and the sign-once restore marker set; ignored for a wallet with this seed, refused for one with another (F-S5-17). The phrase must be a **yewd (or YEW) phrase**: a ycashd phrase derives other transparent keys ("Restore from the recovery phrase", below) |
| `-paramsdir=<dir>` | ycashd's (`~/Library/Application Support/ZcashParams`, `~/.zcash-params`) | the Sapling parameters the signer proves with |
| `-yellowback=0` | off | ycashd's acknowledgement: a wallet that has held YED (`getwalletinfo.yed_held`) may spend as plain YEC while the node reports Yellowback not live; logged at start and on each such send (below) |
| `-backendindexer=<ip:port>` | — | koganyd's indexer gRPC listener (`[rpc] indexer_listen_addr`): its chain-tip and mempool streams wake the wallet between polls; never the source of truth |
| `-backendexitgrace=<s>` | 20 | with `-stopbackend`: exit once the backend has been gone this long after it was up (H6: the node stopped itself); 0 = never |
| `-backendlostexit=<s>` | 10 on regtest, else 0 | with `-stopbackend` and a cookie: once the backend has been gone this long with its cookie left (a crash), log it and end with SIGKILL, as the node did; 0 = never |
| `-disablewallet`, `-mocktime=<t>`, `-pqfeerate=<YEC/kB>`, `-pqfalconheight=<h>`, `-sendchangeback` | | ycashd's, read as ycashd reads them; the functional harness passes them |
| `-debug` | off | log each method called |
| `-help`, `-version` | | |

`stop` answers `"yewd stopping"` (`"yewd stopping (backend stopping)"` with `-stopbackend`) and the
process exits about 200 ms later; SIGINT and SIGTERM stop it too; `encryptwallet` stops it as it stops
ycashd. With `-stopbackend` the pair is one node both ways: yewd also exits when its backend has stopped
by itself (an `AbortNode`, a `stop` sent to the node) and has not come back within
`-backendexitgrace`. Logs go to stderr.

## The wallet (S1)

- **Files.** `<datadir>/<net>/signer/seed.json` (mode 0600 in a mode-0700 directory: the phrase,
  the signer's alone; sealed under the wallet passphrase after `encryptwallet`) and `<datadir>/<net>/yewd/wallet.json` (public material,
  issue counters, the address book, the processed tip with a window of 288 recent block hashes,
  and the wallet transactions' bytes and block positions; coins, notes and balances are derived
  from them at load, as ycashd derives them from `mapWallet`). Nothing secret is in `wallet.json`.
  `<datadir>/<net>/wallet.dat` stands in for the two (a restored `backupwallet` file, or a small
  note yewd writes): removing it means what it means to ycashd, the next start opens a **new** wallet
  (the old `yewd/` and `signer/` are moved aside as `*.wiped-<time>`, never deleted).
- **Keys (K-24).** The façade holds the signer's public bundle: the BIP32 account node
  `m/44'/347'/0'` (CKDpub for `/{0,1}/i`, 101 keys held from the next unissued one per chain:
  ycashd's `-keypool` + 1), the Sapling DFVK of
  `m/32'/347'/0'` (diversified addresses, trial decryption, nullifiers) and a pool of PQ public
  keys (20 of lookahead per scheme, topped up by asking the signer, as ycashd's `TopUpPQKeys`).
  The same seed in the YEW app sees the same transparent and Sapling coins.
- **Restore from the recovery phrase** (`-mnemonicfile`, as ycash6 beta2's seed-only restore).
  The wallet scans from genesis. A payment to a held key marks it used, and the windows follow: a
  coin is found after a gap of up to **100 unused transparent addresses** (101 is missed, as on
  ycashd) or **20 unused post-quantum keys per scheme**. Keys are used in the order the original
  wallet issued them, not in chain order, so when the window grew during a scan, the scanned blocks
  are read again (the **re-pass**, logged as `the key lookahead moved during the scan; re-checking
  the scanned heights up to <tip> (pass <n>)`), until a pass grows nothing. A restore reads its blocks
  about twice; an ordinary sync, in which no unissued key is paid, reads each block once. The
  scan's progress (`scan` in `wallet.json`: the first block, the pass, the next block of a re-pass)
  is written every 2,000 blocks or 30 s and when the backend is lost, so a restore stopped part-way
  resumes there. `getwalletinfo.restore_in_progress` is true until the restore's scan reached the
  node's tip with no re-pass owed **and** the node has the chain: it reports it is synced (ycashd's
  `initial_block_download_complete`; on koganyd, its tip at its header chain's and at its estimated
  height), or it is at its header tip (`blocks` = `headers`) with peers for 60 s (at once on
  regtest). The second test closes a restore on a chain no block extends (a paused testnet, a
  regtest chain with an old tip), which a node never calls synced: ycashd stays in initial block
  download while its tip is older than `-maxtipage`, and koganyd stays behind its clock estimate
  (beta4 list item 2; ycashd's own wallet keeps its restore marker there until a later start).
  While the node's headers are ahead of its blocks the restore stays open, and every re-pass starts
  at the birthday, so a restore against a node still syncing finds keys whose payments an earlier
  sync read. Wallet calls wait for the scan (the
  barrier); progress is logged every 60 s. A reorg during a re-pass makes it read again. `lookahead_incomplete` is always false: the transparent window is derived from the
  account's public key, so even an encrypted, locked wallet holds it. Past the gap: issue addresses
  with `getnewaddress` (`getnewaddress pq` / `pqslh` for post-quantum keys) beyond it, then restart
  with `-rescan`.
  **A ycashd phrase and a yewd phrase are not interchangeable for transparent coins.** yewd (and
  YEW) derive ECC keys at `m/44'/347'/0'/{0,1}/i`; ycashd 6.x derives its seed's transparent keys at
  `m/44'/<coin>'/0x7FFFFFFF'/{0,1}/i`. Restoring a ycashd phrase in yewd (or the reverse) does not
  bring its transparent (`s…`) coins; move them with a send instead.
- **Sync.** The node's RPC is the truth: every wallet RPC first brings the wallet to the node's
  best block (`getbestblockhash`; the fork point found in the recent-hash window, every wallet
  transaction above it rewound; new blocks read whole with `getblock <hash> 0`; the mempool with
  `getrawmempool` + `getrawtransaction`), so a script's `generate` then wallet RPC never sees stale
  data (H1). A reorg deeper than the window rescans from the birthday (H2). While the backend
  cannot be reached a wallet RPC answers `-28` (H5).
- **YED outputs are never spent as plain YEC (beta2).** Every path that selects transparent or
  post-quantum coins for a plain YEC spend takes the YED outpoint set from the node's index, and
  only when the node can answer for it: `yed_getinfo` must say `healthy: true` and
  `yed_listtokens` must answer with a list (any other shape is an error, review YEW-REVIEW-3 L3),
  else the spend is refused with the C++ lines' string
  ("refusing to spend as plain YEC while the Yellowback index is unhealthy (…)…") and the node's
  error is logged. "Yellowback not live" is the node's `-32601` on `yed_getinfo` (the yed_*
  commands exist exactly where the vault upgrade and a YED attestor set are configured); then no
  token can exist and sends proceed, every own output of exactly `TOKEN_VALUE` (0.0001 YEC) still
  reserved unless `-yellowback=0` (an RPC-filtering proxy answers `-32601` too; the YEW app's
  classifier keeps such outputs HELD the same way, review L3), **unless the wallet has held YED**: the write-once
  `yed_held` marker in `wallet.json` (set when the wallet first sees a YED token of its own,
  commits a transaction whose payload assigns it YED, or issues a holder key with
  `yed_getnewaddress` p2pkh/pq) makes every such spend refuse ("This wallet has held YED, but
  Yellowback is not live on the connected node, …") unless yewd runs with `-yellowback=0`. The
  C++ lines refuse to start in that case; yewd refuses at send time instead, because it can be
  pointed at another node without a restart.
- **`sendtoaddress`, `sendmany`, `fundrawtransaction`: ordinary (ECC) coins only (beta2 audit
  M-1, review LOW-1/LOW-2, as the C++ lines).** The coins these calls choose are P2PKH coins; a
  post-quantum coin is spent by naming its address in `z_sendmany`, which returns the change to it
  (a `fundrawtransaction` input the transaction already names stays). When the ECC coins do not
  cover the payment and the wallet holds post-quantum coins `z_sendmany` would spend (confirmed,
  not coinbase, unlocked, not an output YED holds, FN-DSA-512 only once Falcon is active), the
  call is refused with the C++ lines' text, "Insufficient funds in ordinary transparent addresses;
  this wallet also holds <amount> YEC at post-quantum addresses: send from one with z_sendmany,
  which returns the change to it", and each call's code (`sendtoaddress` -4, `sendmany` -6,
  `fundrawtransaction` -32603); otherwise the insufficient-funds errors are unchanged. Beta4
  (item 7, as the C++ lines): outside regtest, when the wallet holds mature coinbase at
  post-quantum addresses, each of these refusals ends with "; this wallet also holds <v> YEC of
  mining rewards (coinbase) at post-quantum addresses, which can only be sent to a shielded
  (Sapling) address, with no change: send them with z_sendmany from the address that holds them,
  which names the exact amount to send". yewd knows no `-regtestshieldcoinbase`, so on regtest it
  never adds this sentence. ycashd started with that flag does add it.
  `z_shieldcoinbase` from an ECC address or `"*"` is not served; from a post-quantum address it is
  yewd's extension (below).
- **A post-quantum coinbase is shielded with `z_sendmany` (beta3, as the C++ lines).** This holds
  where the post-quantum coinbase rule is not in force (mainnet and the slow testnet today: no
  heights set). From step 1 of that rule (fast testnet: 527,008) a mature post-quantum coinbase is
  an ordinary coin for yewd, and from the Sapling no-deposit height (fast testnet: 536,224) a send
  to Sapling is refused. A pool can
  pay a block reward straight to a post-quantum address (the node's `getcoinbasetemplatefor`).
  Such a coin is immature for 100 confirmations: it is in `getwalletinfo`'s `immature_balance`,
  not in any balance and not in `listunspent`. Once mature, `z_sendmany` from the address spends
  it only when every recipient is shielded, only with no change, and only when the address's
  other coins do not cover the send; it never enters a transaction with a transparent recipient
  or transparent change (the network would refuse it: a coinbase is spent only into the shielded
  pool). The wallet refuses the other shapes itself, wherever that rule holds: change left over is
  "When shielding coinbase funds, the wallet does not allow any change. … To spend the selected
  coins, send exactly <amount> to shielded recipients (the <selected> selected less the fee
  <fee>)." (`-4`). An "Insufficient transparent funds…" refusal (`-6`) names what the send could
  not use, in the C++ lines' words (beta4 item 7). When the address had no ordinary coin to spend,
  the lead becomes "Insufficient transparent funds: this address has no coins this send can
  spend." Then come, each only when it applies:
  - mature coinbase left out because a recipient is transparent: "The address holds <v> YEC of
    mining rewards (coinbase), which can only be sent to a shielded (Sapling) address, with no
    change: send exactly <a> to one Sapling address (the <v> of rewards less the fee <f>)."
    Above 100 rewards the sentence reads "(the largest <n> of the <m> rewards, <s>, less the fee
    <f>), then send again for the rest.";
  - immature coinbase: "The address holds <v> YEC of mining rewards that are not spendable yet: a
    reward needs 101 confirmations, and the next one needs <k> more; it can then only be sent to
    a shielded (Sapling) address, with no change.";
  - ordinary coins below `minconf`: "The address holds <v> YEC with fewer than the <n>
    confirmations this send requires (minconf): wait for them, or pass a lower minconf."

  The minconf sentence also ends an ECC or Sapling address's insufficient-funds refusal (not
  `ANY_TADDR`'s), and the "coinbase outputs will not be selected" note no longer appears for a
  Sapling source.
  `sendtoaddress`, `sendmany`, `fundrawtransaction` and `z_mergetoaddress` still leave a
  post-quantum coinbase out. `z_shieldcoinbase` from the address moves it in one call (beta4, a
  yewd extension: next item).
- **Paying a miner at a post-quantum address: what a miner or pool operator must know.**
  - What follows is for a network where the post-quantum coinbase rule is not in force (mainnet
    today); from step 1 a post-quantum reward needs no shielding.
  - Pay a post-quantum block reward to an address held in a yewd or ycashd wallet. The YEW app and
    the web wallet cannot tell that a coin is a coinbase (lightwalletd's `GetAddressUtxos`, the
    light-client coin listing, carries no such flag): they show the reward as spendable, and the
    node refuses their sends until the coin is 100 blocks deep and the send has only shielded
    recipients and no change.
  - Move it with `z_sendmany` from the address to a shielded address once it has 101
    confirmations. Coins are taken largest first and a selection holding a coinbase allows no
    change, so name an amount, read the exact amount in the refusal, and send that. An amount
    within the largest reward selects that one coin, so a call moves one reward unless the amount
    named is more than it; then the next coin joins and the refusal names the amount for all the
    coins selected. Two rewards of 6.25 at an FN-DSA address (amounts made up; the fees are those
    ycashd 6.22 charges on regtest for one and two FN-DSA inputs, and yewd charges the same in front
    of koganyd: every refusal, fee and transaction shape of `qa/parity/yewd_pq_coinbase_spend.py`
    is compared with ycashd's wallet; an SLH-DSA input costs more; the refusal always names the
    exact figure):

    ```
    z_sendmany "<sqf… address>" '[{"address":"<ys1… address>","amount":1}]'
      -> -4 When shielding coinbase funds, the wallet does not allow any change. The proposed transaction
            would result in 5.249935 in change. To spend the selected coins, send exactly 6.249935 to shielded
            recipients (the 6.25 selected less the fee 0.000065).
    z_sendmany "<sqf… address>" '[{"address":"<ys1… address>","amount":7}]'
      -> -4 … would result in 5.49988 in change. To spend the selected coins, send exactly 12.49988 to
            shielded recipients (the 12.50 selected less the fee 0.00012).
    z_sendmany "<sqf… address>" '[{"address":"<ys1… address>","amount":12.49988}]'
      -> both rewards in one transaction: no transparent output, Sapling outputs only
    ```

  - Or, in yewd since beta4, `z_shieldcoinbase` from the address (next item): the wallet computes
    the exact amount itself. ycashd accepts a post-quantum source in `z_shieldcoinbase` too, and
    `z_mergetoaddress` leaves coinbase out on both.
  - A transparent (ECC) reward and a Sapling reward are unchanged.
- **`z_shieldcoinbase` from a post-quantum address (beta4).** ycashd accepts a post-quantum source
  as well, beside its transparent ones; yewd serves only the post-quantum source. `z_shieldcoinbase "<pq address>" "<Sapling address>" ( fee ) ( limit ) ( memo )
  ( privacyPolicy )` shields the address's **mature coinbase only** (its ordinary coins stay where
  they are) to one Sapling address, at the exact amount: the coins less the fee, so there is no
  change. It builds the same transaction as an exact-amount `z_sendmany` that selects the same coins
  (post-quantum inputs, no transparent output, one Sapling output padded to two) and charges the same
  fee: a post-quantum spend's fee on its real size (`PQBuilderFee`, the default raised to it; an
  explicit `fee` below it is refused `-4`, above the post-quantum cap refused). The arguments, the
  defaults (`limit` 50, 0 meaning as many as one transaction carries; policy `AllowRevealedSenders`)
  and the result (`remainingUTXOs`, `remainingValue`, `shieldingUTXOs`, `shieldingValue`, `opid`) are
  ycashd's. Coins are taken largest first, at most `MAX_PQ_INPUTS_PER_TX` (100) per call, and the
  ones past the limit are reported as remaining for the next call. The operation is listed under
  method `z_shieldcoinbase` (`z_getoperationstatus`). Refusals: no mature coinbase, `-6` "Could not
  find any coinbase funds to shield.", followed when the address holds immature rewards by "The
  address holds <N> YEC of immature mining rewards (coinbase); a mining reward can be shielded after
  101 confirmations, the first of these in <k> more blocks."; a transparent destination, `-25`
  "Cannot shield coinbase output to a p2pkh address." (`p2sh`, `post-quantum` likewise); an address
  the wallet does not hold, the `-5` of `z_sendmany`. `z_shieldcoinbase` from any other source (an
  ECC address, `"*"`) stays outside the façade's scope (`-32601`), so yewd answers it as before.
  The façade checks its arity as ycashd does (2 to 6 arguments).
- **A submission's answer lost (review M1).** A transaction the node accepted always returns its
  txid (a failing sync after it is a warning). When `sendrawtransaction`'s answer is lost, the
  wallet asks the node for the txid of the bytes; not found, the call answers "…status unknown,
  txid <txid>: check before sending again", the inputs stay locked, and every submission is
  refused, nothing sent, until the outcome is certain (review YEW-REVIEW-3 L1): the node has it
  (refused once, "reached the node"), or it is dead and its coins are released, either because
  the chain is 10 blocks past its `nExpiryHeight` (the node's tip, or the wallet's last synced tip
  while the node cannot answer, so it always clears) or because one of its inputs is spent by
  another transaction 10 blocks deep. One "not found" from the node is not final: a timed-out
  submission can be processed late, and yewd can be pointed at another node. Until then the
  refusal names the height at which the coins clear. The operator can release them sooner with
  `clearunknownsubmission "txid"` (the outstanding txid only; it needs no node): **if that
  transaction reached any node it can still be mined until its expiry height, and a payment sent
  again from the released coins can go out twice.** Only the node's rejections `-25`, `-26`,
  `-27` count as a refusal; any other JSON-RPC error (a proxy's `-32603` or `-1`) or transport
  failure is "status unknown" (review L2). Nothing is submitted again automatically.
- **Coinbase (H8).** A new wallet's first external address is its coinbase address, the transparent
  one `-initwallet` prints. ycash6 `-disablewallet` mines only with `-mineraddress=<it>
  -minetolocalwallet=0`; kogany takes it as its `miner_address`.
- **Which address to mine to, by height.** The post-quantum coinbase rule has two heights per
  network (fast testnet: step 1 at 527,008, step 2 at 535,072; mainnet and the slow testnet: none
  set). Where the next block is:
  - below step 1, or on a network without the heights: the transparent address of `-initwallet`
    (both node lines also pay a post-quantum miner address from PQREADY; before step 1 its
    reward is shielded like any coinbase).
  - from step 1, below step 2: that transparent address or a post-quantum address of the wallet.
  - from step 2: a post-quantum address only. ycash6 refuses to start with any other
    `-mineraddress` ("from height … a coinbase pays post-quantum addresses only"), and koganyd
    answers `getblocktemplate` with `pq-coinbase-miner-address`.

  yewd makes the post-quantum address with `getnewaddress pq` (FN-DSA-512 once that scheme is
  active at the next block, SLH-DSA before; `getnewaddress pqslh` is always SLH-DSA). The call
  needs the running pair, so `-initwallet` cannot print it: start the backend with no miner
  address, start yewd, call `getnewaddress pq`, then set `-mineraddress=<it> -minetolocalwallet=0`
  (kogany: `mining.miner_address`) and restart the backend. A backend that mines to the
  transparent address has to be moved to a post-quantum one before step 2.

## Recovering a mining reward paid to a YEW address

A pool can pay a block reward to the post-quantum address the YEW app or the web wallet shows
(`sqf…` FN-DSA-512, `sqs…` SLH-DSA; `tqf…`/`tqs…` on the testnets). The network spends a coinbase
only after 100 blocks. Where the post-quantum coinbase rule is not in force (mainnet today), it
also allows no transparent output: no ECC recipient, no post-quantum recipient and no change, so
the reward goes to a Sapling address first, at the exact amount. From step 1 of that rule (fast
testnet: 527,008) yewd spends a mature post-quantum reward as an ordinary coin, and from the
Sapling no-deposit height (fast testnet: 536,224) a send to Sapling is refused: skip step 3. The YEW app and the web wallet cannot build that transaction (they cannot tell a
coinbase from an ordinary coin), so restore the recovery phrase in yewd and move the reward there.
The funds are not lost, and the phrase keeps working in the app.

1. **Wait for maturity.** A reward can be moved once it has 101 confirmations. Before that yewd
   counts it in `getwalletinfo`'s `immature_balance` only.
2. **Restore the phrase in a new yewd wallet** beside a synced koganyd (or a ycash6
   `-disablewallet`), as in "Running yewd beside koganyd": write the YEW phrase on one line of a
   file readable only by you, then start yewd once with `-mnemonicfile=<file>` and a `-datadir`
   that holds no wallet yet. The restore scans from genesis and wallet calls wait for it.
   `getwalletinfo.restore_in_progress` turns false when the scan is done. Delete the file after
   the start. The app's first post-quantum receive address of each scheme is the restored wallet's
   key 0 of that scheme (`signer/tests/yew_phrase_address.rs` checks this through the app's own
   `receive_address`). Then:

   ```sh
   ycash-cli validateaddress <sqf… address>            # "ismine": true
   ycash-cli listunspent 101 9999999 '["<sqf… address>"]'   # the rewards, "generated": true
   ycash-cli z_getnewaddress sapling                    # -> <ys1… address>, the wallet's own
   ```

3. **Move the rewards to Sapling, at the exact amount** (only where the coinbase rule is not in
   force; from step 1 send them as ordinary coins). Use either call:

   - `z_shieldcoinbase` (yewd since beta4; ycashd accepts a post-quantum source too). The wallet
     works out the amount: all mature rewards at the address (at most `limit`, default 50; at most
     100 per transaction) less the fee, with no change. Call it again while `remainingUTXOs` is
     not 0.

     ```sh
     ycash-cli z_shieldcoinbase <sqf… address> <ys1… address>
       -> {"remainingUTXOs": 0, "remainingValue": 0.00000000, "shieldingUTXOs": 3, "shieldingValue": 18.75000000, "opid": "opid-…"}
     ycash-cli z_getoperationresult '["opid-…"]'      # "status": "success", "result": {"txid": …}
     ```

   - `z_sendmany` (yewd and ycashd, beta3 on). Name a round amount, then send exactly the amount
     the refusal names. A selection that holds a reward allows no change:

     ```sh
     ycash-cli z_sendmany <sqf… address> '[{"address":"<ys1… address>","amount":1}]'
       -> operation failed, -4: When shielding coinbase funds, the wallet does not allow any change.
          The proposed transaction would result in 5.249935 in change. To spend the selected coins,
          send exactly 6.249935 to shielded recipients (the 6.25 selected less the fee 0.000065).
     ycash-cli z_sendmany <sqf… address> '[{"address":"<ys1… address>","amount":6.249935}]'
     ```

   **The exact-amount rule.** The amount sent is the rewards selected less the fee, to shielded
   addresses only. Anything else is refused by the wallet before it reaches the node. A send to an
   ECC or post-quantum address answers `-6`, naming the rewards the address holds and the exact
   amount that moves them to Sapling. A round
   amount answers `-4`, naming the exact one. `z_sendmany` takes the largest rewards first and adds
   a reward only while the amount needs it. An amount below the largest reward therefore moves one
   reward per call. Name more than one reward to move several in one transaction.

   **Fees seen** (regtest, beta3 ycashd and yewd, and this branch's yewd, in front of ycashd and of
   koganyd; the same as on the fast testnet, report of 2026-11-18): **0.000065 YEC for one FN-DSA-512
   (Falcon) reward** and **0.00028 YEC for one SLH-DSA reward**. Each further input adds its own
   size. The refusal and the `z_shieldcoinbase` result always give the figure.
4. **Send on.** The Sapling note can be spent once it has the confirmations the call asks for
   (`z_sendmany`'s `minconf`, 1 by default in yewd; ycashd's default is 10). Send to any address,
   for example an ECC address or a post-quantum one:

   ```sh
   ycash-cli z_sendmany <ys1… address> '[{"address":"<s1… address>","amount":5}]'
   ycash-cli z_sendmany <ys1… address> '[{"address":"<sqf… address>","amount":5}]'
   ```

   Coins received this way are ordinary coins, not rewards: no coinbase rule applies to them.

Tested end to end on regtest (`qa/recover_pq_reward.py`): a pool pays four Falcon rewards and one
SLH-DSA reward to the app's addresses of a phrase through `getcoinbasetemplatefor`, the phrase is
restored with `-mnemonicfile`, and the rewards are moved and sent on as above. Every node runs
`-regtestshieldcoinbase`. In the koganyd column a ycash6 peer with the flag must accept every
transaction and block, because koganyd's regtest does not enforce the rule. Run from a ycash6
checkout's `qa/rpc-tests`:

```sh
ZCASHD=<ycashd> YEWD_BIN=<yewd> [YEWD_KOGANY=<koganyd> YEWD_YCASH6_PEER=1] \
  <workspace>/.venv/bin/python <yew>/yewd/qa/recover_pq_reward.py --srcdir=<dir of ycashd> --tmpdir=<dir> --portseed=<n>
```

A beta3 yewd does not serve the call and refuses it. The script
records that refusal and moves the rewards with `z_sendmany` instead.

**Do not use a YEW address as a mining payout.** Pay post-quantum rewards to an address held in a
yewd or ycashd wallet, which knows coinbase and shields it.

### A deposit a bundle skipped

A Yugen deposit (`yugen_shield`, `z_sendmany` from a transparent or Sapling source) may be
bundled by a miner, and a mined bundle may **skip** it (the pool at its cap, or its coin not
yet spendable: rules S2/S3). It has not failed: anyone holding its signed record can bundle it
again until its expiry height (anchor + 96). yewd's `gettransaction` and `listtransactions`
show an unmined deposit, skipped or not (the node's `yugen_getblockdata` names only applied
records), with `yugen_deposit: {"state": "pending", "pending_until": N, "note": …}` until
block N. yewd never retries it by itself. To cancel it early, spend one of its input coins
(any send from that coin); after block N it is `expired` and its coins are free.

## The signer (S2)

K-24 (a): the façade builds, the signer signs. `yewd` starts `yewd-signer -datadir=<datadir>/<net>/signer
serve -socket=<sock> -watchstdin` as its child (unless `-signer=<socket>` names one) and keeps the
child's standard input open; the signer exits when the façade does. The socket is
`<datadir>/<net>/signer/signer.sock`, or `/tmp/yewd-<uid>/<16 hex of SHA-256(signer dir)>.sock` when
that path is longer than a Unix socket address takes (macOS: 104 bytes; F-S2-1); both ends compute it
with `yewd_proto::client::socket_path`. Mode 0600, the directory 0700 and the caller's own, and the
signer checks every connection's peer UID (`getpeereid`, `SO_PEERCRED`) against its own, or,
started with `-allowuid`/`-adminuid`, against those lists (the isolated install, below).

**The signer's trust model.** Stated plainly, because a split into processes can read as more
than it is. Design and reasons: decision record
`docs/decisions/2026-11-29-signer-trust-boundary.md` (Y-W13). There are three processes: the
**signer** (`yewd-signer`: every spending key, the recovery phrase), the **façade** (`yewd`: it
parses RPC input and the node's answers) and the **Yugen engine** (`yewd-yugen`: it parses chain
data and mailbox-host answers, talks to the hosts and runs the provers).

*What holds in every install.*
- **No spend authority leaves the signer.** The engine runs on the Yugen account's *viewing*
  keys (`yugen_view_keys`: no Falcon signing seed, no recovery keys, no account key, no seed)
  and holds no transparent key. It states a transfer by its parts; the signer rebuilds the
  whole transfer with its own keys, checks it against what the user asked for, and signs only
  its own bytes (`sign_yugen_transfer`). No request gives the Yugen seed, the recovery phrase
  or any private key without the export passphrase.
- **The engine cannot name a recipient, and cannot ask the signer itself.** Its only line to
  the signer is a socket pair it inherits from the façade. The façade attaches the intent of
  the RPC it is serving (the typed address, amount and memo, or the withdrawal address), one
  signature a call; a payment queued for the next sync is signed from the façade's own record
  (`<datadir>/<net>/yugen-intents.json`, outside the engine's directory), once, and a call
  whose signature was used leaves no queued payment behind. **That record is kept, and signed
  from, only when the engine runs confined** (the built-in sandbox on macOS, a `-yugenwrap`
  launcher elsewhere): without one the engine is the façade's user and could write an entry
  itself, so a payment that would have to wait for the mailbox hosts is refused with an
  error that says so, and nothing queued is ever signed. A read call gets no signature.
  A queued payment not sent within 1,152 blocks (about a day) **expires**: it is dropped,
  reported in yewd's log, and never signed after that. A signature refused for a reason
  that can pass (the wallet locked, the signer out of reach) is asked for again at the next
  sync, three times at most; any other refusal marks it failed with the reason. **Every
  signature is written ahead** (sixth review round, 1): the request goes to the façade's
  signature log (`<netdir>/yugen-intents.signed.json`, fsynced) before the signer is asked,
  and the signature reaches the engine only after the log (and a queued payment's record)
  says `signed`; a write that fails withholds it, and a log that cannot be read, is too
  large or is damaged stops every Yugen payment until it is repaired (never overwritten). A
  record that yewd left half way through its signature was therefore never handed out: it
  is reported `interrupted` (not paid) and never signed again. **A signed payment is
  followed on the façade's own node, never on the engine's word**: the record keeps the
  transfer's nullifiers, anchor and the digest of its bytes, and after each engine run the
  façade asks its node (`gettransferstatus`): `submitted` while the transfer is in the
  mempool, `mined` at the node's height only when the transfer the node mined is the signed
  one (another transfer spending the same note is `conflicted`: not paid), each followed for
  100 blocks more so a reorganisation corrects it, `unmined` only once the tip is past the
  anchor + 96 (the expiry height) + 100 blocks without it. A record still followed is never
  pruned. The `z_sendmany` operation of a queued payment reads this record, not the engine's
  files, and ends at `submitted` or `mined`. **No payment twice** (seventh review round,
  A; eighth, 1 and 2). yewd keeps its own log of every transfer it had signed
  (`yugen_listsigned`) and decides each on its own node, never on the engine's word.
  **The rule**: a signed transfer holds later payments back until it is **mined** (a
  block's transfer with exactly the signed bytes) or **six blocks past its last minable
  height** (`anchor + 96`; for a `conflicted` one, six blocks past the block whose
  transfer spent its note). Nothing else ends the hold. Meanwhile it is **sent** for as
  long as yewd's node shows it in its mempool (the txid is the node's; a txid the engine
  answers proves nothing, and a transfer the mempool dropped is undecided again: "was
  sent …, no longer in the node's mempool"), **replaced** for as long as a transfer that
  had to spend one of its notes is sent or mined, and otherwise **open**. A call whose
  signature was handed out and whose transfer the node does not show is answered -4 "this
  payment was SIGNED … UNDECIDED …" (or "CONFLICTED … NOT paid"), whatever the engine
  reported. Then:
  - **while a signed transfer is open, every new payment** (`yugen_send`,
    `yugen_withdraw`, the Yugen account's `z_sendmany`, Yugen -> Sapling) **is refused**
    (-4, the earlier payment named), unless the call carries
    **`pay_while_undecided: true`** (in `yugen_send`'s options object, `yugen_withdraw`'s
    third or fourth parameter, or the `z_sendmany` recipient object), which means
    **replace**: the new transfer must spend a note of every open transfer, and of every
    transfer one of those had replaced that could still be mined (a replacement of a
    replacement still conflicts with the original). yewd names the nullifiers (from its
    log) in the signing request, tells the engine which notes to spend (`-mustspend`),
    and the signer signs only a transfer that spends them as notes of the account;
    consensus then admits **at most one** of the replaced transfers and the new one. The
    answer carries a `warning` saying so (`yugen_send` and `yugen_withdraw` then answer
    the object, not the bare txid). No waiting window: a user can replace at once, and
    while yewd's node shows the replacement the replaced transfer holds nothing back; if
    the replacement leaves the mempool unmined, the replaced one is open again. The
    refusal names the option only when it would work. Not replaceable: more open
    transfers over different notes than one transfer's two spends cover, and an entry
    signed by an earlier yewd (which did not record which nullifier is a note's): the
    refusal then says so and names the block their holds end at. yewd signs no transfer
    whose anchor leaves fewer than 16 blocks to be mined in (the engine's own anchor
    always leaves 78 or more). The replacement set is computed again when the engine
    asks for the signature: if a transfer became open in between (its replacement left the
    mempool) and the new one does not replace it, nothing is signed;
  - **the same payment again**, when an earlier copy was signed, never sent, and is now
    replaced by another transfer, is made as a replacement of that copy: the new copy
    spends its note (the copy conflicts only with its replacement, which may still leave
    the mempool);
  - **the same payment again** (the same canonical recipient, amount and memo; for Yugen
    -> Sapling the same Sapling address, amount and memo) while the first copy is sent, or
    was mined less than 100 blocks ago, is refused: "already sent, txid …" (a client that
    timed out and retries does not pay twice). **`pay_again: true`** pays a further time
    on purpose and replaces none of the copies; without it `pay_while_undecided: true`
    replaces every copy that is sent and not mined (a mined one stays paid; with only a
    mined copy the call is still refused). With both options `pay_again` decides the same
    payment and `pay_while_undecided` what is open. yewd's node refuses a transfer that
    conflicts with one in its mempool, so a replacement of a copy that is still **sent**
    stays undecided until the first is mined: the option is of use once the first copy
    has left the mempool. A different payment is not held back;
  - **a queued payment still waiting** (and not past its expiry) holds back a payment to
    the same canonical recipient (the short hash of the static address, read by the
    signer: full or short form, a payment request stripped, any letter case), whatever
    the options; **`yugen_cancelqueued <id>`** removes it (it is then never signed), so a
    mailbox host that withholds a record cannot keep the user from paying. A recipient
    the signer does not read is refused. A queued payment that was signed is on the same
    log, held like a direct one, and the scheduled sync signs no queued payment while any
    transfer is open.

  The engine records a transfer
  (its notes pending, its bytes kept) before it submits it, so an accepted submission whose
  answer was lost is followed too, and it releases the notes only past the expiry height
  plus the same 100 blocks. `yugen_listqueued` lists the façade's record with what the user
  asked for and the transfer's txid, newest first; `yugen_listsigned` the façade's log of
  signed transfers, each decided by its node (`sent`, `mined`, `conflicted`, `undecided`,
  `replaced`, `expired`, `requested`, `refused`; `detail`, a sentence where the word alone
  would mislead; `holds`, true when it holds a payment back now; the nullifiers; what it
  replaced). **A payment call is answered by yewd, not by the engine**: a success is
  yewd's own object (the node's txid, anchor, expiry, fee, and `route` when it is
  `request` or `static`); a call that ended without a signature is the engine's error,
  marked as such, or a queued payment as exactly `{status: "pending", id, message}`, or
  -4 "nothing was signed: not paid". **What a read passes on from the engine**
  (`yugen_status`, `yugen_sync`, `yugen_getbalance`, `yugen_getbalances`,
  `yugen_listreceived`, `yugen_rescan`, and `yugen_listsubmitted`, the engine's own list:
  submitted, mined, unmined, unknown, failed, replaced; a transfer the node lost while it can
  still be mined is submitted again, the same bytes; `unknown`: its note was spent by another
  transaction and the engine has nothing left to compare, so it does not say paid or not paid:
  ask the recipient) is marked: `source: "engine output (not
  verified by yewd)"` on an object and on each row, the same words before a text. Text of
  the engine's that reaches a user (an error of a call that signed nothing, a queued
  payment's failure) carries that prefix
  (decision record §5.9, M4; §5.10; §5.12).
- **A Yugen sync session counts only when it is complete**: every package list of every epoch of
  its range read from the mailbox hosts. Until then `yugen_sync` gives the reason in
  `sync_incomplete` (null after a complete session): also while the hosts have not reached the
  session's boundary (shortly after each 16th block that is normal), and after a run that was
  stopped. A long range takes many runs: one works about a minute on it, and keeps the mailbox
  epochs (1,152 blocks each, up to 36 lists) that no later block can change and, within an epoch,
  every list it read whole (a session stopped there ends at the boundary it began with, and the
  next one follows at once); a rescan, or a reorganisation below the boundary they were read at,
  starts again. The size limit of a list follows its epoch. After a session that got no
  further the hosts are asked again after 30 to 60 s, then twice as long each time, at most an
  hour. Other hosts (`-yugenhosts`) are asked at once and for the whole range; the same ones
  within about a minute after the machine slept, and after a `yugen_sync` of yours when the pause
  is a minute old (that call itself never asks a host).
- **A transfer handed over is its payment until it can no longer be mined**: the engine sends
  the same bytes again, to the bundlers and as a leaf to the node, whatever a bundler or the
  node answered, and signs nothing new for that payment before the transfer's expiry height
  and 100 more blocks are scanned. Until then the payment shows as `submitted`; then as
  `unmined` (not paid). An error of `yugen_send` that names a transfer says so: look at
  `yugen_listsubmitted` before paying again. yewd's signer signs a queued payment once; a
  replacement (`pay_while_undecided`) must spend the first transfer's notes, so at most one of
  the two can be mined.
- **A `wallet.json` the engine cannot read is refused and left as it is.** To go on, move the
  file away: the engine starts a new state from the keys and a scan finds the notes again, but
  the queue and the open transfers are not in it (`pending-tx/` still holds their bytes). Do not
  repeat a payment that was queued or open before `yugen_listsigned` and the recipient agree
  that it was not paid.
- **A payment waits for a sync that is running** (yewd runs one engine at a time; the engine
  locks `engine.lock` in its directory, and a second one answers an error): between two runs
  of a long read it goes first or waits for one run, about a minute, at most about five when a
  host is slow (every call to the hosts ends 300 s after its run began; 600 s, then 1,200 s, after
  runs in which not one list was read in that time).
- **What a host hands over is checked against the wallet's own chain scan**: the note is in the
  note tree at its position, that gives its height, and it is spent when a scanned block spends
  it. For this the engine keeps the nullifiers of the scanned blocks (about 130 bytes per
  transfer in its state file, less than the note tree there takes); a complete session drops all
  but the last 1,300 blocks or so. While hosts give no complete session the record grows with
  the chain, and a wallet with no record (a first run after an update) reads the scanned blocks
  once more from its node, all of them, whatever it finds. **No nullifier of a note is sent to
  a node elsewhere, or to a host.** A node on a loopback address is asked whether its mempool
  spends a note (at most 256 notes per session): such a note is pending. With a node elsewhere,
  and between two sessions, a note that another copy of the wallet is spending shows as
  spendable until its spend is mined.
- **Failing hosts do not hold payments.** A new payment to an address with a payment request, to a
  full address or to a short address already resolved, and a withdrawal, never ask a host. A
  queued payment whose address is resolved is sent whatever becomes of the package lists. Only
  the first payment to a **short** address needs both hosts to agree: until then
  it stays queued with the reason (`error`). If that or `sync_incomplete` stays, use another host
  pair (`-yugenhosts`), or an address with a payment request (`yugen_getnewaddress`).
- **Reorganisations.** The engine's chain scan keeps the hashes of its last 100 blocks
  (above the node's deepest reorganisation, 99), checks the last one at the start of every
  scan, and on a reorganisation goes back to the fork point (the note tree, the notes found
  and spent above it, the scan's tag hits, a host session past it) and reads the new branch;
  deeper than the window it scans again from activation. A node whose tip is below the
  wallet's last scanned block is **behind**: the scan says so and changes nothing (it never
  rewinds on such a node's word), unless the node's chain differs from the kept hash at or
  below its tip: that is a reorganisation to a shorter, heavier chain and is rewound (sixth
  review round, 10). `yugen_rescan` (and yewd's `-rescan`, at the first Yugen
  call, asked for again only when that call failed before the engine started) scans again
  from activation on request, keeping the spends it submitted pending until it finds their
  notes again; no file needs to be deleted by hand. The engine writes `summary.json` beside
  its state (notes, queued payments, submitted transfers, no note tree), which is what the
  façade reads for the account's rows, so the state file may grow past any read limit.
- **The engine has no authority at the node.** It is given neither the node's address nor
  its cookie or password. Its node calls go to the façade on the same inherited line, and
  the façade makes only these on its own connection, each with exactly the parameters it
  takes: `yugen_getinfo`, `yugen_getblockdata <height>`, `getblockcount`,
  `getblockhash <height>`, `gettransferstatus <hex>`, `validateaddress <address>`,
  `z_validateaddress <address>`, `submittransfer {tx, route: "leaf"}` and
  `sendrawtransaction <hex>`. Every other call (a node wallet's `sendtoaddress` or
  `dumpprivkey`, `backupwallet`, `stop`, `invalidateblock`, `setban`) is refused before the
  node is asked. **yewd is made for a node without a wallet** (koganyd, or
  `ycashd -disablewallet`); it prints a warning at start when its node answers
  `getwalletinfo`, because that wallet's keys are outside the signer and every RPC client
  of yewd reaches them through the calls yewd forwards.
  The engine runs as the façade's user and can open the signer's socket by its path; that
  gets it nothing: **the signer signs, answers keys, exports and imports on the façade's
  channel only** (a socket pair the signer inherits from the yewd that starts it; for a
  signer someone else starts, the first connection that asks after its start, later only by
  a secret that connection was given). A connection by path may `lock`, and in the
  single-user default `unlock` and `encrypt` (the operator's commands).
- **A deposit** (`sign_yugen_deposit`): the signer checks the recipient's note and package,
  that `rseed` and the KEM coins are the seed's PRFs, that own change with value is recoverable
  from the seed (its outgoing tag is the account's at a counter below 4,096, which yewd's
  restore tries, and is at or below the signer's record for the epoch, none skipped), and that transparent change is
  a seed key below a fixed index bound. The engine's two dummy spends are signed by a throw-away
  key; the value is authorized by the transparent inputs, which the signer signs.
- **Every Yugen account seed is the signer's** (`yugen_adopt_seed`,
  `<signer dir>/yugen-account.json`, sealed with the wallet): the phrase's, an earlier yewd's
  own, or an imported `yugenseed=` line's. **Which seed is adopted is the signer's decision,
  not a file's.** An earlier yewd's *sealed* seed (`legacy-seed.sealed`, a dump's
  `yugensealed=` line) opens only under a key made from this wallet's own phrase, so it
  vouches for itself; the façade moves it once (it records what was in the engine's
  directory when this version first starts, `<datadir>/<net>/yugen-migration.json`, and
  never again takes a seed from there). A *plain* seed (an old state file's `seed`, a
  `yugenseed=` line of another account) is stored in an **encrypted** wallet only with the
  wallet passphrase in the same request: the operator's `yewd-signer adopt -from=<file>`,
  typed at the terminal. So a wallet on its phrase's seed never changes account because of
  a file someone planted, and the façade says so when it meets one ("remove that file").
  **Upgrade path**: a wallet with a sealed legacy seed needs nothing; an encrypted wallet
  whose earlier yewd left a *plain* seed answers every Yugen call with the `adopt` command
  until the operator has run it once; `z_importwallet` of a dump whose `yugenseed=` line is
  another account's into an encrypted wallet is refused with the same command. In a wallet
  that is **not encrypted** there is no passphrase to ask for: the façade's one-time move
  and `z_importwallet` adopt a plain seed as before (whoever can forge the record there can
  read the recovery phrase itself: encrypt the wallet). A dump's `yugenseed=` line and its
  address comment are the signer's own data; **every dump of a wallet now carries a
  `yugenseed=` line** (the account seed the signer holds, the phrase's own too), so a dump
  is a full copy of the Yugen account's spend authority, as it is of every other key.

*What a compromised engine can still do* (it holds the viewing keys and a network connection):
1. read everything the account does (balances, notes, counterparties, memos) and send it
   anywhere;
2. refuse or delay service, build transfers the node rejects, leave a signed transfer
   unsubmitted (the signature is good for that transfer only, within its anchor's window);
3. not show a wrong *receiving* address through yewd: an address it makes reaches the user
   (`yugen_getaddress`, `yugen_newaddress`, `z_getnewaddress "yugen"`) only once the signer
   confirms from its own keys and yewd's configured mailbox hosts that it is the account's
   (encapsulation key, hosts, flags and payment request included). The façade's list
   (`<netdir>/yugen-addresses.json`, outside the engine's directory) holds the confirmed
   **static** addresses only and alone feeds `z_listaddresses` and the rows; an address
   with a payment request (a one-time address) is confirmed by the signer each time it is
   asked about and never listed, so one-time addresses cannot fill the list. A list that
   cannot be read is an error, never an empty list; an earlier yewd's list is migrated a
   few lines per call, every line, and counts as migrated only when each line was
   confirmed or refused by the signer (sixth review round, 5; seventh, C). What the engine
   prints elsewhere (its own command line, a log) is not checked;
4. delete or replace this wallet's address record at the mailbox hosts (payers then fail to
   resolve it: denial, not misdirection, since a short address commits to its record);
5. publish the wallet's future dummy nullifiers, or leave signed transfers unsubmitted
   (denial). Since the third review round the signer skips no counter (below), so a restore
   by the specification's gap of 20 still finds every counter the signer signs unless 20
   consecutive signed counters of an epoch (ten transfers in a row) went unmined. Before,
   one unmined transfer signed at `top + 18, top + 19` and a retry at `top + 38, top + 39`
   were enough to put the change past such a restore (yewd's own restore, which tries every
   counter below 4,096, finds it either way);
6. in a deposit, choose what the signer does not check: the package bucket (a wrong one hides
   the payment from the recipient's normal sync until a full restore), the expiry beyond the
   anchor rule, the zero note's fields.

7. not choose where change goes in the counter space: **the signer keeps a record of
   outgoing-tag counters** (`<signer dir>/yugen-otag.json`, per epoch one past the highest
   counter it has signed) and signs each output's counter only when it is exactly the
   epoch's next (none skipped, **none signed twice**: sixth review round, 7; a retry after a
   failed submission takes the next ones), below 4,096 in any case. After a restore of the signer the
   engine reports the account's tags its scan found; the façade reads each named transfer
   from its own node, and the signer accepts a tag only when it is its own at that counter in
   the transfer's anchor epoch, and only along a chain from its record with no step above
   the gap (review finding G: decision record §5.3);
8. lock the wallet (`lock` by the socket's path) where it can reach a Unix socket (not under
   the macOS sandbox): denial;
9. **hide a success, withhold a signed transfer, or claim a success it never asked a
   signature for**: answer an error, or a made-up txid, for a payment, submit it later, or
   never. The user is told by yewd, not the engine: SENT with the node's txid while
   yewd's node shows the transfer, SIGNED and UNDECIDED (or CONFLICTED) otherwise, and
   "nothing was signed: not paid" for a "success" of a call that had no signature (a
   payment call passes on nothing of the engine's but its error text, marked, and whether
   the recipient was paid by request or static address). While a signed transfer is open
   a new payment must replace it (`pay_while_undecided`: it spends a note of every open
   transfer and of those they replaced), so the engine cannot get two mined, also not by
   a replacement built to expire or a transfer the mempool drops (decision record §5.12,
   A; §5.13). Left: it can make a payment fail; after a replacement **which** of the two
   is mined is not the user's choice (a miner's, or the engine's if it reaches a miner
   first); and what the engine prints in a **read** (`yugen_status`, `yugen_sync`, the
   balances, `yugen_listsubmitted`) is its own, marked `source: engine output (not
   verified by yewd)`, never checked;
10. with a leaked viewing key (`ovk_view`; a past engine compromise for instance), **pay for
   deposits carrying the account's own tags**. Since the seventh review round this no
   longer stalls an intact signer: its counter record is complete for every epoch after
   the one it was begun in (`born_epoch`: the epoch of yewd's node's tip + 95 at the
   record's first contact, or of its first signature's anchor + 95; since the eighth
   round a record that never signed has one too), and there the signer follows only its
   own signatures; chain reports are ignored. The
   planted tag is then on chain twice (the planted output and, later, the wallet's own at
   that counter), which shows the public that the two transactions belong together: only
   what the key's holder knows and could publish anyway. **A leaked viewing key cannot be
   revoked: move the funds to a wallet of a new seed.** In the epoch the record was begun
   in (and before: a restored signer, a lost `yugen-otag.json`) reports are still followed
   and about **103** such deposits (two tags each, steps of 20: 40 counters per deposit)
   use up the 4,096 counters: the wallet cannot send until the next epoch (8,064 blocks,
   about a week), once. **Capacity**: two counters per signature, so 2,048 signatures per
   epoch; past that every payment is refused until the next epoch starts. **Lost
   record**: counters signed before the loss whose tags the engine leaves out of its
   report can be signed again (linked outputs, no loss of funds); when restoring the
   signer's directory from a backup, delete `yugen-otag.json` so the record is rebuilt
   from the chain. A restore made just after a reorganisation of more than 95 blocks across
   an epoch boundary can set `born_epoch` one too low (the same linking). Two signers on
   one seed keep two records and sign the same counters: never run two. No counter is
   signed twice by one record, and none is skipped;
11. slow a long catch-up: a run past `-yugentimeout` (1,800 s) is still stopped, but the
   chain scan writes its state every 500 blocks (atomically), so the next call or scheduled
   sync goes on from the last checkpoint (third review round, item 2; before, a wallet far
   behind on a slow node never caught up);
12. in a deposit, put this wallet's change at an internal address index the signer does not
   track (it checks a fixed bound only); its outgoing-tag counters are on the signer's record
   and, since the fifth review round, skip none, as a transfer's;
13. **during a run**, do what its sandbox allows, with up to 256 processes more than the user
   had when the run started (macOS; 2,048 threads on Linux, where the limit counts threads:
   `RLIMIT_NPROC`, per user, so for the run's length those slots are taken from the user's
   other programs) and files of at most 8 GiB (both hard limits too since the fifth review
   round: the engine cannot raise them). **After the run** what it left is killed: when
   yewd starts, before each run and after it, every stray is stopped and then killed, round
   after round until two listings in a row find none; a run does not start while one is
   left (one left after a run does not undo that run's answer: a warning, and the next run
   is refused), and the façade never waits for a pipe such a process holds (decision record
   §5.9, M1, and the fifth round). **macOS**: a stray is a process of the user whose
   program is the engine's and that was orphaned (adopted by `launchd`); one whose starter
   is alive (another yewd, a node using the same binary as its prover, a shell) is left
   alone; the profile lets the engine run no other program. **Linux**: the yewd program is
   a child subreaper, so an orphan of the engine is adopted by yewd, and a stray is every
   descendant of yewd outside the trees of the processes yewd started (the signer, a live
   run), whatever its program and whether its executable can be read; each signal goes
   through a pidfd after its start time is checked, never to a recycled number. The path
   rule stays there for what an earlier yewd left (a process that runs another program or
   hides its executable escapes that one). Under a Linux launcher with a PID namespace (the
   bubblewrap example) the namespace ends with the run as well. A process that forks
   without pause can slip between a listing and its signals for as long as it keeps that
   up, bounded by the run's process limit;
14. **when it runs without a sandbox** (`-yugensandbox=0`, or Linux without a launcher),
   read what the system shows of other processes of its user: their arguments and
   environment. Under the macOS profile it cannot (since the fifth review round it reads
   facts of itself only and no `sysctl` but the `hw.` names, §5.7 (c)), nor under the
   bubblewrap launcher (a PID namespace and a `/proc` of its own). yewd erases a password
   given on its own command line at once and warns, and `yewd-signer` a recovery phrase
   (`-mnemonic=<words>`; `-mnemonic=-` reads it from standard input); without a sandbox **a
   node started with `-rpcpassword=` on its command line exposes that password**: give it
   in the node's configuration file or use its cookie. Passwords in `yewd.conf` and cookies
   are files the sandbox does not let the engine read.

It cannot sign a spend, use the hash-only exit or mode 1, change a recipient, amount, memo,
fee or withdrawal script, get a signature, a key or an export from the signer on any path, or
make the signer adopt a seed. **Beyond the signer's interfaces it can do what its OS user and
its sandbox allow**: see the three installs below.

*What a compromised façade can still do*, in every install. All of the above (it can ask for
the viewing keys), and, **whenever the wallet is unlocked or is not encrypted, spend the
wallet's funds with no request from the user**. The façade is the party that tells the signer
what the user wants, for every kind of funds:

- Yugen: it states the intent of `sign_yugen_transfer` (recipient, amount) itself;
- transparent, post-quantum and vault funds: `sign`, `sign_act`, `sign_set` are checked
  against a preview and an outflow cap that **the façade supplies** with the request;
- Sapling: `sapling_build` builds and signs the transaction the façade describes;
- deposits and attestations: `sign_yugen_deposit` (to a Yugen address the façade names) and
  `sign_attestation`.

The signer's checks make each request self-consistent (it signs what it is shown, never a
blind digest, and a Yugen transfer only as it rebuilds it); they do not know what the user
asked. So the split does not bound a compromised façade's spending. Closing that needs the
user's confirmation on a display the façade does not control (a hardware signer, a prompt in
the signer's own terminal); **that is not built**. What an install can still take from a
compromised façade is listed per install below. It also sees every passphrase typed over
the RPC (`walletpassphrase`, `encryptwallet`, the export passphrase).

*The three installs, after a compromise of the engine or of the façade.*

| | Single-user, no sandbox (Linux default; macOS with `-yugensandbox=0`) | Single-user, engine in a sandbox (**macOS default**: built in; Linux: `-yugenwrap`) | Isolated (`-signer=<socket>`; sandbox required) |
|---|---|---|---|
| **Engine**: a signature, key or export from the signer | no (not on the relay, not by the socket's path) | no | no |
| **Engine**: the signer's files | **yes, it is the same user**: `seed.json` is the recovery phrase in the clear when the wallet is **not encrypted**, sealed when it is; it can also replace them | no | no (another user's, mode 0700) |
| **Engine**: the façade's files | **yes**. It reads yewd's RPC cookie (or the password in `yewd.conf`) and is then **an RPC client: while the wallet is unlocked or not encrypted it spends like one**. A forged entry in `yugen-intents.json` is not signed (queued payments are off without a sandbox). A forged migration record gets a planted seed adopted only in a wallet that is **not encrypted** (an encrypted one asks the operator for the passphrase). It can replace a binary the user can write | no (its own directory only) | no with the guide's launchers; if the operator's launcher confines nothing, yes |
| **Engine**: the node | the nine calls of the allow-list through the façade; plus whatever the node's own cookie file allows if this user can read it (a ycashd of the same user: **its whole RPC, its wallet included**) | the nine calls only (no file, no route to the node) | the nine calls only with the guide's launchers |
| **Engine**: other Unix sockets, other programs, the clipboard, the user's other files, files outside the home directory | yes | **no** on macOS: an allow-list profile (no file but the system's libraries, its binary and its directory; no program but itself; no Mach service, so no LaunchServices and no pasteboard; no Unix socket; TCP to the mailbox hosts' ports only; tested with real proving). It still sees whether a path exists. Linux bubblewrap launcher: an example not run by the tests; it shares the host's network namespace (every local TCP port, abstract Unix sockets) | as the column to the left |
| **Engine**: capture the passphrase by serving a socket of its own where `yewd-signer unlock\|encrypt` connects | **yes** if it can replace the socket file (same user). The tool checks whom it talks to before it prompts (the socket's directories and file are the signer user's and writable by nobody else, the connected process is that user's and, on macOS, runs the same `yewd-signer`), which stops another user, not the same one: that user can run a changed copy or replace the binary. The executable check is made on macOS only (Linux does not show another process's program for a signer that is not dumpable), and a program file replaced since the signer started (an upgrade) is not compared. Type passphrases only when you started the signer yourself | no (it can make no socket) | no (the socket's directory is the signer user's) |
| **Engine**: view the account, deny service (items 1 to 11 above) | yes | yes | yes |
| **Engine**: lock the wallet, or `encrypt` a wallet that is not encrypted with a passphrase of its own (by the socket's path) | yes: denial, until the phrase is restored from its backup | **no** (no Unix socket) | only if its launcher lets it reach the socket, and then `lock` only |
| **Façade**: spend while the wallet is unlocked or not encrypted | yes | yes | yes |
| **Façade**: the signer's files (the phrase when not encrypted; replace, `init`, `restore`) | yes | yes | no |
| **Façade**: the wallet passphrase | when typed over the RPC | when typed over the RPC | never, with `-norpcpassphrase` and `yewd-signer unlock` |
| **Façade**: unlock, export keys, import keys, adopt a seed, clear the sign-once record | yes | yes | no, with `-norpcpassphrase` (the operator's) |
| Another process of the user attaching to the signer or the façade | refused as far as a process can arrange it (Linux: not dumpable; macOS: `PT_DENY_ATTACH`); not exercised by a test | same | same |
| **Residual**: a reorganisation deeper than 100 blocks | a payment the façade decided (`unmined`, `conflicted`, `mined`) or a refusal that ended can be wrong afterwards; the engine scans again from activation | same | same |
| **Residual**: a malicious node, alone or with the engine | yewd decides `sent`, `mined`, `conflicted` and the tip on its own node's word. **What holds whatever the node says**: a payment made as a replacement (`pay_while_undecided`) shares a note with the transfers it replaces, so at most one of them is mined; and no signature is given without the log entry. **What a lying node can still do**: hide or delay a transfer it took (the user sees `sent` and waits), refuse one (the user sees `undecided` and may replace), and, by inventing a block that spends the note, a height past the expiry or a mempool entry (for as long as it keeps saying so), make yewd take a transfer for decided or sent when it is not: a later payment is then not a replacement, and both can be mined | same | same |
| **Residual**: a second payment | not while a signed one is open: neither mined, nor in the node's mempool now, nor replaced by one that is, and not yet six blocks past its expiry (it must be a replacement, which also spends a note of what the open ones replaced); and not the same payment again while the first is sent or was mined less than 100 blocks ago, unless the user says `pay_again`. Left: `pay_again` after a lying node's "sent"; a reorganisation deeper than six blocks that brings back an expired or conflicted transfer, or deeper than 100 that removes a mined one; an entry of an earlier yewd, and more open transfers than one replacement covers, which hold payments back until their holds end instead of being replaceable. A node that loses its mempool makes the payments it held undecided until they are mined or replaced | same | same |
| **Residual**: the disk the engine writes | the signature log is on the same volume: an engine that fills it stops every Yugen payment (denial, never a double payment) | same | the log is the façade's; the launcher decides the engine's volume |
| **Residual**: what the sandbox cannot hide | n/a (no sandbox) | macOS: whether a path outside its rules exists (the error tells: the existence oracle); System V semaphores and shared-memory segment creation, which macOS's sandbox does not mediate (a narrow channel to another process of the user; POSIX named shared memory and semaphores are refused, tested) | as the column to the left |
| **Residual**: network reach on the mailbox ports | any host, any port | TCP to the mailbox hosts' **ports** on any host (the profile filters by port, and by host only for this machine), plus the resolver when a host is a name: what the engine sees can leave through those ports | as the launcher allows |
| **Residual**: strays | a process of the engine that forks without pause can slip between a listing and its signals while it keeps that up (bounded by the run's process limit) | same | same |
| **Residual**: Linux | the subreaper stray sweep, the `/proc` uid reading and the bubblewrap launcher are lint-clean for Linux and **have never been run on Linux**: the Linux columns are unproven | same | same |

So: the **single-user install without a sandbox** (Linux by default) is defence in depth
against bugs and against RPC callers, plus a signer that no longer answers the engine; it is
**not** a boundary against code running as the wallet's user, because that code has the
user's files (the RPC cookie among them). On macOS yewd runs the engine in its built-in
sandbox by default, which makes the engine column hold there; on Linux give
`-yugenwrap=<launcher>` (payments that wait for the mailbox hosts need it). Encrypt the wallet (the
files are then sealed and nothing is signed while it is locked). The **isolated install** additionally takes the signer's
files, the passphrase and every administrative request away from a compromised façade; it
does not stop that façade from spending while the wallet is unlocked. Keep unlock windows
short. Root, the kernel and physical access are out of scope everywhere.

*The isolated install* (operator-activated; `docs/isolation/README.md` has the steps and
example units). The signer runs as its own OS user with its directory outside the façade's
tree, `-allowuid=<façade uid>` and `-adminuid=<operator uid>` (two different users) instead of
"its own user", `-exchangedir` for the files it exchanges, and the façade is started with
`-signer=<socket>` and `-yugenwrap=<launcher>`: with `-signer=` yewd does not run the engine
without a launcher. The signer gives its channel to the first connection that asks after its
start, so the two services are started and restarted together (the example units do that;
the wallet is locked again after a restart).

| Option | Where | Meaning |
|---|---|---|
| `-allowuid=<uid>` (repeatable) | `yewd-signer serve` | users in the façade role; with it or `-adminuid`, only listed users connect |
| `-adminuid=<uid>` (repeatable) | `yewd-signer serve` | users in the operator role (every request) |
| `-norpcpassphrase` | `yewd-signer serve` | the façade role makes no request that carries a passphrase, imports or exports a key, adopts a seed, or changes the sign-once record (refused with code `role`) |
| `-exchangedir=<dir>` | `yewd-signer serve` | `dump`, `backup`, `import_dump` name regular files directly inside this directory only; a dump or backup is always a new file (a name that exists is refused); an isolated signer without it refuses the three |
| `unlock [-timeout=<s>]`, `lock`, `encrypt` | `yewd-signer` | the operator's commands, on the signer's socket (`-socket` or `-datadir`); passphrase from the terminal (echo off) or standard input, asked for only after the tool has checked the signer (its user: `-signeruid=<uid>`, else the tool's own user, never one taken from a path; with `-signeruid` a symbolic link on the socket's path is refused unless it sits in a directory of root's that no other user can write; decision record §5.11, 6). An isolated install's operator always gives `-signeruid=$(id -u yewd-signer)` |
| `adopt [-from=<file>]` | `yewd-signer` | the operator hands the signer a Yugen account seed that is not the phrase's (an earlier yewd's `legacy-seed.sealed` or state file, or a hex line on standard input). A plain seed: the wallet passphrase is asked for (an empty line for a wallet that is not encrypted) and the signer checks it. Operator role; in a single-user install also by the socket's path, for an encrypted wallet, with the passphrase |
| `-channelfd=<n>` | `yewd-signer serve` | set by the yewd that starts the signer: descriptor `n` is the façade's channel, and no connection by the socket's path is |
| `-signer=<socket>` | `yewd` | a signer someone else runs; the façade then never runs `init` or `restore`, and refuses a backup named with `-wallet` with the command to run |
| `-signerdir=<dir>` | `yewd` | the directory of the signer the façade starts itself, instead of `<datadir>/<net>/signer` |
| `-yugenwrap=<command>` | `yewd` | run the engine under this command (a sandbox launcher that execs its arguments and keeps descriptors 3 and 4 open); examples in `docs/isolation/`; with `-signer=<socket>` a launcher is required: on macOS the built-in sandbox (`-yugensandbox`) is one |

**Protocol version 3** (`yewd-proto`; version 2 removed `yugen_engine_seed`, version 3 added the façade's channel, `open_channel`: decision record Y-W13). One JSON object per line each way, in order:
`{"version": 3, "op": <op>, "body": <body>}` → `{"result": <kind>, "body": <body>}`. A request of
another version is refused (`bad-version`) before it is read further.

| `op` | body | answer `result` |
|---|---|---|
| `hello` | — | `hello` `{version, network, seed_fp}` |
| `public` | `{"pq": [[scheme, from, count], …]}` | `public` (S1's `PublicBundle`) |
| `sign` | `SignRequest` | `signed` `{tx, sighashes: [hex\|null]}` |
| `sign_act` | `{tx, keys: [KeyRef]}` | `act_sigs` `{payload, msg, sigs: [65-byte hex]}` |
| `sign_set` | `{tx, branch_id, index, prevout, set_id, role, keys: [KeyRef], acknowledge_restore}` | `set_sigs` `{sighash, msg, sigs}` |
| `list_signed` | — | `records` `{restored, records: [{setid, prevout, role, sighash}]}` |
| `import_signed` | `[record]` | `imported` `{imported, present}` |
| `acknowledge_restore` | — | `acknowledged` (the records) |
| any | | `refused` `{code, reason}` |

`SignRequest` = `{tx, branch_id, inputs: [{prevout: {outpoint, script, amount_zat}, key: KeyRef,
carrier_bundle?}], own_outputs: [{n, key, bond_locktime?}], gate_path, outflow_cap_zat, preview:
{sign: [{vin, outpoint, amount_zat}], outputs: [{n, amount_zat, address|script, mine, kind}], fee_zat,
outflow_zat}}`; `KeyRef` = `{"kind": "none"}` | `bip32 {chain, index}` | `pq {scheme, index}` |
`pq_owner {scheme, index, selector}` | `carrier {chain, index}` | `bond {chain, index, locktime}` (S3: the
CLTV path of a bond `P2SH(<locktime> CLTV DROP <pk> CHECKSIG)`, scriptSig `<sig> <redeem>`); a `bip32`
reference with `chain` 2 names the signer's imported key `index` (`importprivkey`, S3); `gate_path` = `yec` | `vault` |
`owner` | `yed` | `raw`.

**Policy** (`signer/src/sign.rs`), in this order, before any signature leaves the signer:
1. the transaction parses; a shielded one is refused (Sapling spends are built whole in the signer, K-24);
2. **every input is bound to a prevout**: one `inputs[i]` per `vin[i]`, its outpoint equal to
   `vin[i].prevout`, a non-empty script, an amount in `[0, MAX_MONEY]` (`unbound-input`);
3. every key named is derived and must own the script it signs or recognises: the P2PKH of the
   BIP32 key, the `TX_PQPKH` of the PQ key, the V/I whose owner is the PQ key (selector 2/3 of a V, 3 of
   an I), the carrier `P2SH(carrierScript(pk, SHA256(bundle)))`, an own output's P2PKH / `TX_PQPKH` /
   join bond (`key-mismatch`);
4. the gate path's shape: no template input and no data output on `yec`, at most one template input
   and never an owner key on `vault`, the owner's key at input 0 on `owner` (`gate`);
5. the preview is recomputed from the bytes and the prevouts (`yewd_proto::preview::compute`) and must
   equal the request's: an input signed but not listed is `foreign-input`, any other difference (an
   amount, a recipient, an output, the fee, the outflow) `preview-mismatch`;
6. the net outflow (signed inputs minus own outputs) must not exceed `outflow_cap_zat` (`outflow`);
   the façade sets the cap to what the request itself spends (a payment's amount and fee, a vault's
   amount, the flat fee of an act), and to the fee cap or `allowoutflow` on a hand-off (`vault_send`,
   `set_sendact`);
7. each digest is recomputed (ZIP-243 under `branch_id`; `SIGHASH_ALL|ANYONECANPAY` of the template
   input and `SHA256d("YcashSetSig" ‖ setId ‖ role ‖ prevout ‖ sighash)` for a set signature;
   `SHA256d("YcashSetAct" ‖ P ‖ vin[0].prevout)` for an act), then signed: ECDSA (RFC 6979; recoverable
   compact for set and act signatures, byte-identical to `CKey::SignCompact`), SLH-DSA / FN-DSA through
   yew-core's `pq.rs`. The whole transaction is signed or the request refused (H10).

**Sign-once** (`signer/src/signonce.rs`): `<signer dir>/signonce.json`, fsynced before a set
signature is returned. A different role or sighash for a recorded `(setid, prevout)` is refused
(`set-sign-once`, also when no signature is asked for); the same sighash (the same spend re-funded)
is idempotent; a seed restored from a phrase (`init -mnemonic=`) starts with the restore marker set
(`set-sign-restored` until `acknowledge_restore` or `{"acknowledgerestore": true}`); an import that
differs from a record is refused whole. The façade maps `set-sign-once` / `set-sign-restored` /
`outflow` / `foreign-input` to `-4`, an unreachable signer to `-13`.

**The roles' requests (S3, protocol version 1, additive).**

| `op` | body | answer `result` |
|---|---|---|
| `sign_attestation` | `{key, pubkey, seq, price_micro_usd, cited_height, block_hash}` | `attestation` `{hex (74 bytes), reused}` |
| `cancel_cosign` | `{key, pubkey, seq, set_id, intent, ref_height, block_hash, price_micro_usd?, collateral_zat, minted_cents, claim_threshold_bps}` | `cosign` `{cosig (69 bytes), price_micro_usd, reused}` |
| `sign_message` | `{key, message}` | `message_sig` (65 recoverable bytes, hex; the façade writes base64) |
| `import_key` | `{wif}` | `imported_key` `{index, pubkey, new}` |
| `dump_key` | `KeyRef` | `dumped` (a WIF) |

The public bundle gains `imported` (the imported keys' public keys, in store order).

**S4's requests (protocol version 1, additive).**

| `op` | body | answer `result` |
|---|---|---|
| `encrypt` | `{passphrase, pq: [[scheme, from, count], …]}` | `wallet_state` `{encrypted, unlocked_until}` |
| `unlock` | `{passphrase, timeout}` (the timeout clamped to 0 … 100,000,000 s, Bitcoin Core's limit; ycashd has none) | `wallet_state` |
| `lock` | — | `wallet_state` |
| `dump` | `{path, lines: [DumpLine]}` | `written` (the path) |
| `import_dump` | `{path, zkeys}` | `imported_dump` `{keys, pq, builds, recipients, records, skipped_zkeys}` |
| `import_pq` | `{scheme, index?, seed}` | `imported_pq` `{scheme, index, own, pk, added}` |
| `backup` | `{path, facade}` | `written` |
| `sapling_build` | `SaplingBuildRequest` (`z_sendmany`) | `built` (the transaction, hex) |
| `sign` | `SignRequest` with `sapling: SaplingPart` (a YED builder's Sapling part) | `signed` |
| `yugen_adopt_seed` | `{form: "plain", seed}` \| `{form: "sealed", blob}` (Y-W13 §5.2: a Yugen account seed that is not the phrase's) | `yugen_adopted` `{stored, seed_fp}` |
| `yugen_view_keys` | — (Y-W13 §5.1: the Yugen account's keys without the Falcon signing seed, `rkm`, `sk_a`, `delm`; what the engine runs on) | `yugen_view_keys` `{network, account, nk, ovk_view, rsk, ivk_req, dkm, saltm, falcon_pk, seed_fp, host_del_token}` |
| `yugen_address_keys` | `[{kind, a, b}]` (at most 4,096 address identifiers) | `yugen_address_keys` `[rkh_d hex]` |
| `sign_yugen_transfer` | `{branch_id, spends, outputs, anchor_height, anchor_root, anchor_block_hash, value_balance, vout, otag_counters, intent, must_spend_nfs?}` (Y-W13 §5.1: the parts of a transfer that spends the account's notes, and the user's intent, which the façade states; §5.12: `must_spend_nfs`, at most two nullifiers the transfer must spend as notes of the account, set by the façade for a replacement) | `yugen_transfer_signed` `{transfer, transfer_hash, sig}` (the signer's own rebuild and its signature) |
| `yugen_otag_report` | `{epoch, activation, hits: [{height, transfer, j, c}]}` (Y-W13 §5.3: the account's outgoing tags on chain, the transfers as the façade's node holds them; no hits: the record only) | `yugen_otag_state` `{top, complete}` (one past the highest counter of the epoch on record; `complete`: the epoch is after the record's `born_epoch`, the hits were not followed) |
| `yugen_recipient_key` | the address text (Y-W13 §5.12: no key is used) | `yugen_recipient_key` `{key, request}`: the short hash of the static address the text names, and whether it carries a payment request |

`hello` gains `encrypted` and `unlocked_until`. The encrypted store (`signer/src/seal.rs`): the phrase,
and the imported keys, sealed with ChaCha20-Poly1305 under PBKDF2-HMAC-SHA256 (100,000 iterations) of
the passphrase; `public.json` keeps the public bundle (with every PQ key the façade held) so a locked
signer still answers `public` for them, and refuses (`locked`) a key it would have to derive. A
`DumpLine` is `text`, `key` (a WIF before the façade's text), `pq_seed`, `sapling` (the account's
extended spending key) or `recovery` (the phrase). Imported post-quantum keys (`pqimported.json`) are
named `KeyRef::Pq { scheme, index: IMPORTED_PQ_BASE (2^31) + i }`. `yewd-signer restore -from=<backup>
[-salvage]` writes a backup's signer files back and prints the façade's state (yewd runs it at open
for `-wallet`). **The Sapling build** (`signer/src/sapling.rs`): `sapling_build` builds a whole
`z_sendmany` transaction with librustzcash6's builder (P2PKH inputs, the spends with the façade's
Merkle paths checked against the anchor, the outputs, the exact fee); a `sign` request with a
`SaplingPart` builds and proves the Sapling bundle first, makes every transparent digest over the whole
transaction (ZIP-243 with `hashShieldedSpends`/`hashShieldedOutputs`), signs the carrier, template, bond
and coin inputs as without one, then authorizes the spends and the binding signature. A `z_sendmany`
with a post-quantum party (beta2 D-2, D-4, D-5: a PQ from address, whose change returns to it, or a PQ
recipient, which librustzcash's builder cannot pay) takes that `sign` path on the YEC gate, its PQ inputs
signed with the PQ keys over the same digests; every other shape keeps `sapling_build`. `vault_lock`
takes a funding address, `"from"` (beta2 D-3, `wallet/src/lockfrom.rs`): an ECC or post-quantum
address's own coins (change back to it) or a Sapling address's notes (the same `sign` path).

**The attestation equivocation guard** (`signer/src/attest.rs`, ycash6 S16 / EQV-1 self-protection):
`<signer dir>/attest-signed.jsonl`, one record `(seq, key, citedHeight, blockHash, price, sig)` per
line, appended and fsynced before the signature leaves the signer. The same price again returns the
recorded signature (`reused`); another price for the same `(key, citedHeight, blockHash)` is refused
(`equivocation-guard: seq <s> already signed <p> for height <h>`, or `… this key already signed <p>
for height <h> under seq <s>` for another seq of the same key: EQV-1 binds the key); another block
hash at that height (a reorg) is not equivocation; a torn last line is cut off at load. The signer
derives the key, checks it is the attestor record's (`pubkey`, from the node), and computes the
74-byte message itself (`AttestMessage` over the cited block's hash). A cancel co-signature first
resolves its price (the given one, or the one this key signed for `R`; `price-required` when
neither), refuses a statement under which the vault was claimable (`cancel-statement-claimable`,
RED-4), passes the same guard for `(R, price)`, then signs `CancelCosignMessage` recoverably. A
`sign_message` digest is computed from the text with ycashd's magic prefix, so it can never be a
transaction digest. Imported keys live in `<signer dir>/imported.json` (0600; sealed with the seed after `encryptwallet`); a new
import sets the sign-once restore marker (an imported key brings no history, 07/F-5).

## Harness mode (`YEWD_BIN`)

**S1 adds one step for scripts that mine on a pair node (H8), for the harness chunk to take
over** (`qa/s4_contract.py` takes it for every pair: the wallet first, then the backend with its coinbase
address — except a Yellowback-live node that names no `-yellowbackpayoutaddress`, since ycashd takes a P2PKH
`-mineraddress` as its default payout address, F-S4-1): before the backend of node *i* starts, run `YEWD_BIN -datadir=node<i> -conf=ycash.conf
-regtest -initwallet` and give the backend `-mineraddress=<mineaddress> -minetolocalwallet=0`
(a transparent address: for a chain below step 2 of the post-quantum coinbase rule, "Coinbase (H8)" above)
(`yewd/qa/s1_wallet_reads.py` does this for its one pair node in `setup_network`/`node_args`).

The ycash6 functional harness (`qa/rpc-tests/test_framework/`) gains `YEWD_BIN` beside
`KOGANY_BIN` (the harness chunk implements it; nothing in ycash6 changes for S0). Node *i* becomes
**backend *i* + yewd *i***, and every script keeps talking to `rpc_url(i)`:

1. `initialize_datadir(dirname, i)` writes `node<i>/ycash.conf` as today (`rpcuser💻<i>`,
   `rpcpass🔑<i>`, `rpcport=rpc_port(i)`, `port=p2p_port(i)`, `regtest=1`). **yewd uses that file**:
   `-datadir=node<i> -conf=ycash.conf`, so it listens on `rpc_port(i)` with the script's
   credentials (the non-ASCII user names are handled) and `ycash-cli -datadir=node<i>` reaches it.
2. The backend gets its own directory `node<i>/backend/` and an RPC port outside the harness's
   `rpc_port` range (for example `rpc_port(i) + MAX_NODES` or a port from the same `PortSeed`
   formula with an offset), with **cookie** auth (no `rpcpassword` in its config): ycash6 is started
   `-disablewallet -datadir=node<i>/backend -rpcport=<b>` plus all the node arguments the script
   gave (`-nuparams`, `-debug`, `-mocktime`, `-yellowback*`, …) and the P2P port `p2p_port(i)`, so
   `connect_nodes_bi` and `disconnectnode('127.0.0.1:<p2p_port>')` work unchanged; kogany is
   started from its generated `zakurad.toml` with the same ports.
3. yewd is started
   `YEWD_BIN -datadir=node<i> -conf=ycash.conf -regtest -backendrpcport=<b>
   -backendrpccookiefile=node<i>/backend/regtest/.cookie -stopbackend <wallet args>`,
   where the wallet arguments are the ycashd wallet options split out of the script's
   arguments (`-keypool`, `-exportdir`, `-paytxfee`, `-mintxfee`, `-txconfirmtarget`,
   `-walletnotify`, `-spendzeroconfchange`, `-rescan`, `-wallet`; `-mocktime` goes to both).
   S4 gives `-exportdir`, `-paytxfee`, `-wallet`, `-rescan` meaning (and reads `-salvagewallet`,
   `-developerencryptwallet`, `-paramsdir`); `-keypool`, `-mintxfee`, `-txconfirmtarget`,
   `-walletnotify`, `-spendzeroconfchange` are still reported and ignored. Order does not matter: yewd answers `-28` until the
   backend is up, which `wait_for_bitcoind_start` already retries.
4. `bitcoind_processes[i]` is the yewd process; the backend's process is kept beside it.
   `stop_node` / `stop_nodes` call `stop` on yewd (which stops the backend) and wait for **both**
   processes; `kill9` kills both.
5. Where a script needs the node directly (a `-28`-sensitive start, `assert_start_raises_init_error`,
   the backend's debug log in `check_node_log`), the harness maps it to `node<i>/backend/`.

Because the hook sits at `util.start_node` / `start_nodes` / `stop_node`, it covers scripts on
`BitcoinTestFramework` that call `start_nodes` themselves — both contract suites do — as well as
`YellowbackTestFramework`.

**The contract suites.** `qa/rpc-tests/vault_rpc_contract.py` (two nodes) and
`qa/rpc-tests/yellowback_rpc_contract.py` run unchanged with `YEWD_BIN` set: every node is a pair,
and each documented RPC is checked against its shape and error codes through the façade. In S0
they fail at the first wallet RPC, which is expected; the leg reports *n*/47 (plan §3b S0's
baseline). The count comes from each suite's per-command results: a command whose call answers
`-32601 yewd: not yet implemented` is counted as not served. Pointing them at plain ycash6 (no
`YEWD_BIN`) is the "contract vs ycash6" leg, which proves the harness and the contract copy.
