# The yewd Yugen wallet's interface to ycashd

What the Yugen wallet of yewd (`yewd/yugen`) needs from a Yugen-capable `ycashd`, and the
transaction it submits. Hex is lower-case; 48-byte values are 96 hex characters. The node defines
the final bytes; this file records the shapes the wallet is built and tested against.

## N-ACT: activation

Network upgrade `Yugen`, ordered after Vault: branch id `0x59474e30` (1497845296), version group
`0x59474e47`. Regtest/devnet activate it with `-nuparams=59474e30:<h>`, which needs an explicit Vault
height `<= h`; the height is a multiple of the anchor grid (16). No mainnet or testnet height is set.
`getblockchaininfo.upgrades["59474e30"]` reports it as for Vault. The wallet reads activation and
branch id from `yugen_getinfo` and needs no `-nuparams` of its own.

## W-RPC: node RPCs the wallet calls

- W-RPC-1 `yugen_getinfo` -> `{"rpcversion", "active": bool (next block), "activation_height": n|-1,
  "branch_id": 1497845296, "network", "tip_height", "tree_size", "root": hex48, "anchor_window": 96,
  "anchor_grid": 16}`.
- W-RPC-2 `yugen_getblockdata <height>` -> `{"height", "hash": hex32 (RPC byte order),
  "tree_size_before", "root_after": hex48, "transfers": [{"txid", "index_in_block",
  "transfer": hex (spec §7.1 encoding)}]}`. Output commitments are appended to the note tree in
  block order, transfer order, cm_1 then cm_2 (spec §8). Empty `transfers` below activation.
- W-RPC-3 `yugen_getanchor <height>` -> `{"height", "root": hex48, "block_hash": hex32}` for a grid
  height (spec §8.3; block hash in internal byte order, as the transfer hash binds it).
- W-RPC-4 submission: `submittransfer {"tx": hex, "route": "leaf"}` -> `{"txid", "nf1": hex32}`,
  else `sendrawtransaction <hex>` of a W-TX transaction.
- W-RPC-5 `gettransferstatus <nf1>` -> `{"state": "mempool|mined|unknown", "height"|"txid"}`.

## W-TX: the Yugen transaction

A v4 overwintered transaction with `nVersionGroupId = 0x59474e47` under branch `0x59474e30`,
serialised as a Sapling v4 transaction (header, version group, vin, vout, nLockTime,
nExpiryHeight, valueBalance = 0, no Sapling spends or outputs, no JoinSplits, no bindingSig),
followed by `compactsize(len) transfer || compactsize(len) proof_a || compactsize(len) proof_b`
(proofs inline).

- Balance: the transfer's fee and a positive `value_balance` add to the transparent value in; a
  negative `value_balance` is value out.
- Sighash for transparent inputs: ZIP-243 under the Yugen branch id, with
  `hashYugen = BLAKE2b-256(personal "ZcashYugenTxHash", transfer bytes)` (proofs excluded) inserted
  after `valueBalance` and before `nHashType`. The transfer hash (spec §7.3) binds `vout` when
  FLAG_VB is set.
- Proofs: A is the yugen-proof-a `e2::Proof` serialisation, B the yugen-proof-b2 `ZkLeaf::prove`
  bytes, at the commits in `yewd/yugen/PINS`; the prover configuration is decision Y-W3
  (`decisions.md`).

## W-FINAL: yewd's own `yugen_*` RPCs

`yugen_newaddress`, `yugen_shield [addr, amount]` (`amount` leaves the wallet's transparent
coins and the note holds `amount` less the transfer fee: a stock send to a fresh address of the
wallet, then one deposit of that coin, whose input yewd's signer signs; it answers the deposit's
txid, or with a fourth parameter `{"verbose": true}` an object `{txid, fee, funding_txid,
funding_fee}`), `yugen_send [addr, amount, {"route":"leaf"}]`,
`yugen_getbalance`, `yugen_listreceived`, `yugen_sync`, `yugen_listnotes`, `yugen_status [nf1]`.
yewd finds the engine binary `yewd-yugen` beside itself, under `yewd/yugen/target/{release,debug}/`,
or by `-yugenbin=<path>`; its data lives in `<datadir>/yugen/`.

## W-ACCOUNT: the ycashd wallet's Yugen shapes in yewd (kogany Yugen M5 Y12, decision M5-Q9)

yewd answers the stock wallet RPCs for its Yugen account as ycashd's wallet does (ycash6
`doc/yugen-node.md` N-A1 – N-A4), from the same engine and its `wallet.json`, by ycashd's rules
(`src/wallet/yugenaccount.cpp` `NoteRows`, `GetBalances`, `TxRows`, `TxDetail`):
`yewd/facade/src/yugen_account.rs`. The backend may be ycashd or koganyd: the engine reads only
the W-RPC calls, which both serve with one shape.

- `z_getnewaddress "yugen" ({"onetime": true})`; the addresses handed out are kept in
  `<datadir>/<net>/yugen/yewd-addresses.txt` (ycashd: `ycashd-addresses.txt`) and listed last by
  `z_listaddresses`.
- `z_getbalance <yq…> (minconf inZat)`, `z_gettotalbalance` (`yugen` in `total`, `yugen_pending`,
  `yugen_outgoing_pending`, `yugen_error`; the fields appear where Yugen has a height on the
  backend, `yugen_getinfo.activation_height`). `yugen_outgoing_pending` is wider than ycashd's: it
  also counts the notes held by sends not yet mined, with their change.
- `z_listunspent` (`"pool": "yugen"` rows; a Yugen-only filter lists only them, a mixed filter is
  refused), `z_listreceivedbyaddress <yq…>`, `listtransactions` (merged by confirmations before the
  paging, no rows with `asOfHeight`), `gettransaction` (a `yugen` object; a Yugen-only txid answers
  with it alone).
- `z_sendmany <yq…> [{one recipient}]`: Yugen (leaf; a short address not yet resolved is
  `"pending"` until the scheduled sync), transparent (withdrawal), Sapling (withdrawal to a fresh
  address of this wallet, then the stock Sapling send); the fixed fee 0.002556; one operation id,
  listed with the wallet's by `z_getoperationstatus`, `z_getoperationresult`, `z_listoperationids`.
- `z_sendmany <taddr|zaddr|ANY_TADDR> [{yq recipient}]` (Y-9b): one transaction, as ycashd's
  (`yugen-sendbuild`): a transparent -> Yugen deposit over the wallet's own coins, built by yewd
  and signed by its signer (`sign_yugen_deposit`, YW-1). The engine holds no deposit key and no
  deposit address (Y-W4 is retired, decision record Y-W13). `yugen_shield` is two transactions:
  a send to a fresh transparent address of the wallet, then that coin's deposit.
- Backup: the phrase restores the account (N-A2); `z_exportwallet`/`dumpwallet` write ycashd's
  Yugen section (`# Yugen account`, then `yugenseed=<hex> # yugenaddr=<address>`, ycash6 N-A4)
  from the signer's data: the account seed it holds and the account's first static address in
  its full form as the signer derives it (not the short address the wallet lists, which also
  commits to the mailbox hosts). `z_importwallet` restores a `yugenseed=` line with ycashd's
  `RestoreSeed` rules and refusals (the phrase's own seed: nothing to do; another seed: the
  signer adopts it, `yugen-account.json` in the signer's directory, sealed with the wallet;
  refused when the wallet has an account of another seed). So a ycashd dump
  imports into yewd and a yewd dump into ycashd (test `yugenseed_line_is_ycashds_and_imports_both_ways`,
  N-A2 vector). An earlier yewd's `yugensealed=` line still imports; it is no longer written.

Not yet run end to end: ycash6's `yugen_wallet.py`, `yugen_wallet_encrypted.py`,
`yugen_wallet_rescan.py` and `yugen_wallet_stock.py` with yewd + koganyd in place of the ycashd wallet
need the mixed regtest harness (kogany Yugen M5 Y13); the rules above are unit-tested on a fixture
state (`yugen_account::tests`).

## N-SEED: the engine under ycashd (beta7 CL-9)

ycashd runs `yewd-yugen` built with the feature `node-seed`, one process per call:
`-datadir -network -node -rpccookiefile [-yugenhosts] [-yugenbundlerwait] -seedfd=3 <method> <json>`,
the command line of yew `ab5007fa`, with the same methods and the error object `{"error": message}`
(exit status 1). In this mode:

- the account seed comes on fd 3 (hex, one line); the engine derives every key and signs itself;
- `YEWD_YUGEN_BUNDLERS` is ignored: ycashd forwards each `submittransfer` of the engine to its
  bundlers, so the engine gives a transfer to the node once (route `leaf`);
- a state file written by `ab5007fa` opens; the fields added since have defaults
  (test `the_recorded_ab5007fa_state_opens_with_the_same_balance`, recorded in
  `wallet/tests/data/node_seed`);
- ycashd's `ReleasePendingSpend` clears `notes[].pending` of a transfer that can no longer be
  mined. At open the engine ends that transfer's `submitted` record (`unmined`), releases its
  other notes and drops its `held_pending` entries, so the release is not undone.

The default build refuses `-seedfd` (yewd's engine takes viewing keys only, `-keysfd`).

