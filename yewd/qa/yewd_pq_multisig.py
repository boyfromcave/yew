#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://www.opensource.org/licenses/mit-license.php .

"""
Falcon multisig on yewd (beta7 CL-19; workspace docs/plans/yellowback-pq-multisig-spec.md 4.3, 4.4):
the ten pqmultisig_* calls of node 0 answer as a ycashd wallet answers them.

Node 0 is the wallet under test: a plain ycashd when YEWD_BIN is unset (the reference column), the
pair (ycashd -disablewallet + yewd) when it is set. Nodes 1 and 2 are plain ycashd wallets; node 1
mines. Every node runs with -pqmultisigforms. PQREADY 5, Falcon 10, first use H_U 150.

  - each node makes a co-signer key; node 0 and node 1 make the same rqk... 2-of-3 address and the
    same record from the three keys in other orders (the whole answers are equal)
  - each imports the record and finds its seat; node 1 pays 2 YEC to the address; node 0 and node 1
    list the same balance; z_gettotalbalance with watch-only counts it as FN-DSA-512 on node 0
  - node 0 builds the payment; node 0 and node 1 decode it alike; node 0 and node 1 sign, and
    pqmultisig_combine gives the same answer on both; node 0 finalizes and sends, node 1 mines it
  - wrong calls: node 0 gives the error code and name node 1 gives

    YCASH6_QA=<ycash6>/qa/rpc-tests ZCASHD=<ycashd> [YEWD_BIN=<yewd>] \\
        <venv>/bin/python yewd/qa/yewd_pq_multisig.py --tmpdir=<dir> --portseed=<n>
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
    PQREADY_BRANCH_ID,
    assert_equal,
    connect_nodes_bi,
    nuparams,
    sync_blocks,
    sync_mempools,
)

UNDER_TEST = 0
PQ_H, FALCON_H, H_U = 5, 10, 150
ARGS = [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % FALCON_H, '-pqfeaturesuseheight=%d' % H_U,
        '-experimentalfeatures', '-pqmultisigforms']

_start_node = util.start_node


def _start_node_one_pair(i, *a, **kw):
    """Only node 0 becomes a pair under YEWD_BIN; nodes 1 and 2 stay plain ycashd wallets."""
    saved = os.environ.get('YEWD_BIN')
    if i == UNDER_TEST or saved is None:
        return _start_node(i, *a, **kw)
    os.environ.pop('YEWD_BIN')
    try:
        return _start_node(i, *a, **kw)
    finally:
        os.environ['YEWD_BIN'] = saved


util.start_node = _start_node_one_pair


def failure(fn, *args):
    try:
        fn(*args)
    except JSONRPCException as e:
        return e.error['code'], e.error['message'].split(': ')[0]
    raise AssertionError('no error')


class YewdPQMultisig(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = [util.start_node(i, self.options.tmpdir, ARGS) for i in range(self.num_nodes)]
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        self.is_network_split = False
        self.sync_all()

    def sync_all(self, do_mempool_sync=True):
        sync_blocks(self.nodes)
        if do_mempool_sync:
            sync_mempools(self.nodes)

    def run_test(self):
        n0, n1, n2 = self.nodes
        n1.generate(H_U + 10)
        self.sync_all()

        keys = []
        for n in self.nodes:
            k = n.pqmultisig_newkey()
            assert_equal(sorted(k), ['address', 'index', 'keyhash', 'pubkey', 'scheme'])
            assert_equal(n.pqmultisig_getkey(k['address'])['pubkey'], k['pubkey'])
            keys.append(k['address'])
        a = n0.pqmultisig_create(2, keys)
        assert_equal(a, n1.pqmultisig_create(2, list(reversed(keys))))
        assert_equal(a, n2.pqmultisig_create(2, [keys[1], keys[2], keys[0]]))
        addr = a['address']

        for n in self.nodes:
            r = n.pqmultisig_import(a['record'], 'shared')
            assert_equal((r['searched'], r['found'], len(r['mykeys'])), (True, 1, 1))
        imp0 = n0.pqmultisig_import(a['record'], 'shared', False)
        imp1 = n1.pqmultisig_import(a['record'], 'shared', False)
        assert_equal(sorted(imp0), sorted(imp1))

        n1.sendtoaddress(addr, 2)
        self.sync_all()
        n1.generate(1)
        self.sync_all()
        l0, l1 = n0.pqmultisig_list(), n1.pqmultisig_list()
        assert_equal(sorted(l0[0]), sorted(l1[0]))
        for f in ('address', 'label', 'k', 'n', 'keys', 'balance', 'unconfirmed', 'utxocount', 'record'):
            assert_equal(l0[0][f], l1[0][f])
        assert_equal(l0[0]['balance'], Decimal('2'))
        t = n0.z_gettotalbalance(1, True)
        assert_equal(Decimal(t['transparent_pq']), Decimal('2'))
        assert_equal([Decimal(s['transparent_pq']) for s in t['pq_by_scheme'] if s['pqscheme'] == 2], [Decimal('2')])

        to = n1.getnewaddress()
        tx = n0.pqmultisig_newtx(addr, [{'address': to, 'amount': 1.5}])
        assert_equal(sorted(tx), ['change', 'container', 'expiryheight', 'fee', 'have', 'inputs', 'need'])
        assert_equal((tx['need'], tx['have']), (2, 0))
        d0, d1 = n0.pqmultisig_decode(tx['container']), n1.pqmultisig_decode(tx['container'])
        assert_equal(d0, d1)
        assert_equal((d0['amounts'], d0['fee']), ('checked', tx['fee']))
        ref = n1.pqmultisig_newtx(addr, [{'address': to, 'amount': 1.5}])
        assert_equal((ref['fee'], ref['change'], ref['expiryheight']), (tx['fee'], tx['change'], tx['expiryheight']))
        assert_equal(failure(n0.pqmultisig_finalize, tx['container']), failure(n1.pqmultisig_finalize, tx['container']))

        s0 = n0.pqmultisig_sign(tx['container'])
        s1 = n1.pqmultisig_sign(tx['container'])
        assert_equal((s0['added'], s0['have'], s0['complete']), (1, 1, False))
        assert_equal(sorted(s0), sorted(s1))
        c0 = n0.pqmultisig_combine([s0['container'], s1['container']])
        assert_equal(c0, n1.pqmultisig_combine([s1['container'], s0['container']]))
        assert_equal((c0['have'], c0['complete']), (2, True))
        f1 = n1.pqmultisig_finalize(c0['container'])
        f0 = n0.pqmultisig_finalize(c0['container'], True)
        assert_equal((f0['hex'], f0['txid'], f0['size']), (f1['hex'], f1['txid'], f1['size']))
        assert_equal(f0['sent'], True)
        self.sync_all()
        n1.generate(1)
        self.sync_all()
        assert_equal(n1.getrawtransaction(f0['txid'], 1)['confirmations'], 1)
        assert_equal(n0.pqmultisig_list()[0]['balance'], n1.pqmultisig_list()[0]['balance'])

        bad = [
            ('pqmultisig_create', [2, [keys[0]]]),
            ('pqmultisig_create', [0, keys]),
            ('pqmultisig_create', [2, [keys[0], keys[0]]]),
            ('pqmultisig_create', [2, [keys[0], 'nokey']]),
            ('pqmultisig_decode', ['WVBNVAEC']),
            ('pqmultisig_combine', [[]]),
            ('pqmultisig_getkey', ['nokey']),
            ('pqmultisig_getkey', [keys[2]]),
            ('pqmultisig_import', ['{']),
            ('pqmultisig_newtx', ['nokey', []]),
            ('pqmultisig_sign', [tx['container']]),
            ('pqmultisig_finalize', [tx['container']]),
        ]
        for m, p in bad:
            got = failure(getattr(n0, m), *p)
            want = failure(getattr(n1, m), *p)
            assert_equal((m, got), (m, want))
        print('pqmultisig: node 0 answers as node 1')


if __name__ == '__main__':
    YewdPQMultisig().main()
