#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://www.opensource.org/licenses/mit-license.php .

"""
Sapling no-deposit in the wallet (ycash6 doc/yugen-node.md "Sapling no-deposit"; ycash6 #227,
kogany #79): from the height W the node reports in getblockchaininfo.saplingNoDeposit, a wallet
refuses by name, at the call and before any proof, every send that would add value to Sapling, and
still sends from Sapling (with Sapling change) to transparent and Sapling addresses.

Node 0 is the wallet under test: a plain ycashd when YEWD_BIN is unset (the reference column), the
pair (ycashd -disablewallet + yewd, the harness's YEWD_BIN mode) when it is set. Node 1 is a plain
ycashd that mines and judges every transaction node 0 sends (its mempool and blocks enforce the rule).

Regtest: Vault 16, Yugen 32, step 2 of the post-quantum coinbase rule 40, W 160; node 0 is funded at 140.

  below W   a transparent -> Sapling send is built and mined (nextblock false)
  from W    (the tip at W - 1) z_sendmany from a transparent, a post-quantum or ANY_TADDR source to
            Sapling, and z_mergetoaddress of transparent coins into Sapling, are refused at the call
            (-8, "Sapling no longer accepts new funds: ... (bad-txns-sapling-no-deposit)"); nothing reaches the
            node; Sapling -> transparent (with Sapling change) and Sapling -> Sapling are accepted by
            node 1 and mined in W and W + 1, each with a positive Sapling value balance

Up to 6.25.0-beta6 the node says "withdraw-only" (field, option, texts): both spellings of the option are
given (a node ignores the one it does not know), and either name is accepted from the node.

The Yugen verifier helper must be at <ycash6>/src/yugen-leafverify or $YUGEN_LEAFVERIFY.

    YCASH6_QA=<ycash6>/qa/rpc-tests ZCASHD=<ycashd> [YEWD_BIN=<yewd>] \\
        <venv>/bin/python yewd/qa/yewd_sapling_no_deposit.py --tmpdir=<dir> --portseed=<n>
"""

import os
import sys
from decimal import Decimal

QA = os.environ.get('YCASH6_QA')
if not QA:
    sys.exit('set YCASH6_QA to ycash6 qa/rpc-tests (the harness with YEWD_BIN)')
sys.path.insert(0, QA)

from test_framework import util                                               # noqa: E402
from test_framework.authproxy import JSONRPCException                         # noqa: E402
from test_framework.test_framework import BitcoinTestFramework                # noqa: E402
from test_framework.util import (                                             # noqa: E402
    VAULT_BRANCH_ID,
    assert_equal,
    connect_nodes_bi,
    nuparams,
    sync_blocks,
    sync_mempools,
    wait_and_assert_operationid_status,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS                 # noqa: E402
from test_framework.yugen_util import yugen_helper                            # noqa: E402

UNDER_TEST = 0
YUGEN_BRANCH_ID = 0x59474E30
STEP2, W = 40, 160
FUNDED = 140    # node 1's first coinbase coins are mature (101 confirmations)
YEWD = bool(os.environ.get('YEWD_BIN'))
# The names of the rule a wallet may use: yewd always the new one, a ycashd wallet its own.
NAMES = ['no-deposit'] if YEWD else ['no-deposit', 'withdraw-only']
# The refusal's lead-in: "Sapling no longer accepts new funds" from 6.25.0-beta7, "Sapling <name>" before it.
LEADS = ['no longer accepts new funds'] + ([] if YEWD else NAMES)
ARGS = list(YCASH_UPGRADE_ARGS) + [
    nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, 32),
    '-yugenverifier=' + yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify'),
    '-pqcoinbaseonlyheight=%d' % STEP2, '-saplingnodepositheight=%d' % W,
    '-saplingwithdrawonlyheight=%d' % W,
]

_start_node = util.start_node


def _start_node_one_pair(i, *a, **kw):
    """Only node 0 becomes a pair under YEWD_BIN; node 1 stays a plain ycashd."""
    saved = os.environ.get('YEWD_BIN')
    if i == UNDER_TEST or saved is None:
        return _start_node(i, *a, **kw)
    os.environ.pop('YEWD_BIN')
    try:
        return _start_node(i, *a, **kw)
    finally:
        os.environ['YEWD_BIN'] = saved


util.start_node = _start_node_one_pair


class YewdSaplingNoDeposit(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = [util.start_node(i, self.options.tmpdir, ARGS) for i in range(self.num_nodes)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def sync_all(self, do_mempool_sync=True):
        sync_blocks(self.nodes)
        if do_mempool_sync:
            sync_mempools(self.nodes)

    def mine_to(self, height):
        self.sync_all()
        n = height - self.nodes[1].getblockcount()
        if n > 0:
            self.nodes[1].generate(n)
        self.sync_all()

    def send(self, src, dst, amount, label):
        n0 = self.nodes[0]
        opid = n0.z_sendmany(src, [{'address': dst, 'amount': amount}], 1, None, 'AllowFullyTransparent')
        txid = wait_and_assert_operationid_status(n0, opid)
        print('    ACCEPTED  %s: %s' % (label, txid))
        return txid

    def refused(self, fn, label):
        try:
            fn()
        except JSONRPCException as e:
            msg = e.error['message']
            assert_equal(e.error['code'], -8)
            assert any(msg.startswith('Sapling %s: from height %d no transaction may add value to the Sapling pool'
                                      % (lead, W)) for lead in LEADS) and any('bad-txns-sapling-%s' % name in msg
                                                                             for name in NAMES), '%s: %r' % (label, msg)
            print('    refused   %s: %s' % (label, msg[:110]))
            return
        raise AssertionError('%s: not refused at the call' % label)

    def reported(self):
        """The node's no-deposit object, under the new name or (up to 6.25.0-beta6) the old one."""
        info = self.nodes[0].getblockchaininfo()
        name = 'saplingNoDeposit' if 'saplingNoDeposit' in info else 'saplingWithdrawOnly'
        print('    the node reports %s' % name)
        return info[name]

    def value_balance(self, txid):
        """The Sapling value balance of a transaction node 1 holds in its mempool (it was accepted)."""
        self.sync_all()
        return self.nodes[1].getrawtransaction(txid, 1)['valueBalanceZat']

    def mined_at(self, txid, height):
        assert txid in self.nodes[1].getblock(self.nodes[1].getblockhash(height))['tx'], (txid, height)

    def run_test(self):
        n0, n1 = self.nodes
        print('column: %s' % ('yewd' if YEWD else 'ycashd'))
        taddr = n0.getnewaddress()
        out = n0.getnewaddress()
        zaddr = n0.z_getnewaddress('sapling')
        z2 = n0.z_getnewaddress('sapling')
        self.mine_to(FUNDED)
        pq = n0.getnewaddress('', 'pqslh')     # PQREADY is active (Vault carries it)
        for _ in range(3):
            n1.sendtoaddress(taddr, 10)
        self.mine_to(FUNDED + 1)

        print('== below W')
        assert_equal(self.reported(), {'height': W, 'nextblock': False})
        dep = self.send(taddr, zaddr, Decimal('4'), 'transparent -> Sapling below W')
        assert self.value_balance(dep) < 0
        self.mine_to(FUNDED + 2)
        self.mined_at(dep, FUNDED + 2)

        print('== from W (the tip at W - 1)')
        self.mine_to(W - 1)
        assert_equal(self.reported(), {'height': W, 'nextblock': True})
        pool = set(n1.getrawmempool())
        amount = [{'address': zaddr, 'amount': Decimal('0.25')}]
        self.refused(lambda: n0.z_sendmany(taddr, amount, 1, None, 'AllowFullyTransparent'),
                     'z_sendmany transparent -> Sapling')
        self.refused(lambda: n0.z_sendmany(pq, amount, 1, None, 'AllowFullyTransparent'),
                     'z_sendmany post-quantum -> Sapling')
        self.refused(lambda: n0.z_sendmany('ANY_TADDR', amount, 1, None, 'AllowFullyTransparent'),
                     'z_sendmany ANY_TADDR -> Sapling')
        self.refused(lambda: n0.z_mergetoaddress([taddr], zaddr, None, None, None, None, 'NoPrivacy'),
                     'z_mergetoaddress transparent -> Sapling')
        self.sync_all()
        assert_equal(set(n1.getrawmempool()), pool)
        print('    nothing refused reached the node')

        s2t = self.send(zaddr, out, Decimal('1'), 'Sapling -> transparent, Sapling change')
        assert self.value_balance(s2t) > 0
        self.mine_to(W)
        self.mined_at(s2t, W)
        s2s = self.send(zaddr, z2, Decimal('0.5'), 'Sapling -> Sapling')
        assert self.value_balance(s2s) > 0
        self.mine_to(W + 1)
        self.mined_at(s2s, W + 1)
        assert_equal(Decimal(n0.z_getbalance(z2)), Decimal('0.5'))
        print('all checks passed (%s)' % ('yewd' if YEWD else 'ycashd'))


if __name__ == '__main__':
    YewdSaplingNoDeposit().main()
