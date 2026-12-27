#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://www.opensource.org/licenses/mit-license.php .
"""
The beta7 joining run on real nodes (workspace docs/plans/beta7/sections/clients.md CL-24).

    node 0   ycashd (ycash6) wallet: the miner
    node 1   the yewd pair: ycash6 -disablewallet + yewd + yewd-signer; with KOGANYD, koganyd + yewd + yewd-signer
             (the kogany leg: ycash6 qa's column-3 pair, test_framework/kogany.py YEWD_KOGANY)
    node 2   ycashd (ycash6) wallet: the YecWallet node
    node 3   ycashd (ycash-dd) wallet, with DD_BIN: the second C++ line, an observer and a sender

    PQREADY 5, Falcon 5, Bonsai 130, first use H_U 150; -pqmultisigforms (regtest test option)

Steps (each call and its answer, refusals included, go to $CL24_OUT/calls.jsonl; measurements to results.json):
  1  getblockchaininfo pqfeatures of every node before and from H_U; the N-4 calls on ycashd and yewd, same shapes
  2  2-of-3 with one key in ycashd (node 2), yewd (node 1) and ycashd (node 0, in the YEW light seat): each builds once,
     the other two sign and combine in both orders; the CL-4 refusals
  3  shared signatures: 1, 10 and 50 coins, Falcon and SLH-DSA, from yewd and ycashd: size, fee, signing time; mined
     by node 0, accepted by every node
  4  Bonsai: receive, spend, restore from the seed, the signature limit in validateaddress
  5  six quick sends on each node wallet and yewd
  6  CL-23e: a miner paid at rqb... (getcoinbasetemplatefor); a miner at rqk... refused

    YCASH6_QA=<ycash6>/qa/rpc-tests ZCASHD=<ycash6>/src/ycashd YEWD_BIN_PAIR=<yew>/yewd/target/debug/yewd \\
      [DD_BIN=<ycash-dd>/src/ycashd] [KOGANYD=<kogany>/target/release/koganyd] CL24_OUT=<dir> \\
      python cl24_run.py --tmpdir=<dir> --portseed=<n>
"""

import json
import os
import shutil
import sys
import time
from decimal import Decimal

sys.path.insert(0, os.environ['YCASH6_QA'])

from test_framework import kogany  # noqa: E402
from test_framework.authproxy import JSONRPCException  # noqa: E402
from test_framework.yellowback_util import ATTESTOR_SET_SPEC, YCASH_UPGRADE_ARGS  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import (  # noqa: E402
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, connect_nodes_bi, initialize_datadir, rpc_port, nuparams, start_node, stop_node, bitcoind_processes,
    sync_blocks, sync_mempools,
)

PQ_H, H_B, H_U = 5, 130, 150
STEPS = os.environ.get('CL24_STEPS', '1,3,5,dd,2,4,6').split(',')
# The YEW light wallet reads its chain through lightwalletd-dd's Yellowback service, which a node offers only under the
# vault upgrade with a YED attestor set: a run with step 2y activates Vault at VAULT_H and creates the set in step 2y.
YEW_LIGHT = '2y' in STEPS
VAULT_H = 20
OUT = os.environ.get('CL24_OUT', os.getcwd())
KOGANYD = os.environ.get('KOGANYD')
NAMES = {0: 'ycashd-0', 1: 'yewd-kogany' if KOGANYD else 'yewd', 2: 'ycashd-2', 3: 'ycash-dd', 4: 'ycashd-4'}
REPO6 = os.path.abspath(os.path.join(os.environ['YCASH6_QA'], '..', '..'))
RESULTS = {'steps': {}, 'sizes': [], 'defects': [], 'backend': 'koganyd' if KOGANYD else 'ycashd -disablewallet'}

# The kogany pair's backend config (kogany.yewd_kogany_config -> zakurad_config). The ycash6 harness has no rows for
# the beta7 regtest options; koganyd's keys are crates/zakura-chain/src/parameters/network/testnet.rs
# (pq_bonsai_height, pq_features_use_height). -pqmultisigforms has no koganyd key: kogany builds the forms always
# (zakura-chain network_upgrade.rs PqFeature::multisig_forms_built). -developerencryptwallet is a wallet option.
_BETA7_HEIGHTS = {'-pqbonsaiheight': 'pq_bonsai_height', '-pqfeaturesuseheight': 'pq_features_use_height'}
_harness_config = kogany.zakurad_config


def _beta7_config(args, *a, **k):
    heights, rest = {}, []
    for x in args:
        name, _, value = x.partition('=')
        if name in _BETA7_HEIGHTS:
            heights[_BETA7_HEIGHTS[name]] = int(value)
        elif name not in ('-pqmultisigforms', '-developerencryptwallet'):
            rest.append(x)
    cfg, notes = _harness_config(rest, *a, **k)
    cfg['network']['network']['params']['activation_heights'].update(heights)
    return cfg, notes


kogany.zakurad_config = _beta7_config


class Enc(json.JSONEncoder):
    def default(self, o):
        return str(o) if isinstance(o, Decimal) else super().default(o)


def shape(v):
    """The keys and value types of an answer, for comparing ycashd with yewd."""
    if isinstance(v, dict):
        return {k: shape(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return [shape(v[0])] if v else []
    return type(v).__name__


class CL24(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.dd = os.environ.get('DD_BIN')
        self.num_nodes = 4 if self.dd else 3
        self.setup_clean_chain = True
        self.calls = open(os.path.join(OUT, 'calls.jsonl'), 'a')
        self.yed_args = []

    def node_args(self, i):
        a = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                        '-pqfeaturesuseheight=%d' % H_U, '-experimentalfeatures',
                                        '-developerencryptwallet']
        if i != 3:
            a += ['-pqbonsaiheight=%d' % H_B, '-pqmultisigforms']
        if i == 0:
            a += ['-txindex', '-insightexplorer']
        if YEW_LIGHT:
            a += [nuparams(VAULT_BRANCH_ID, VAULT_H)] + self.yed_args
        return a

    def start(self, i):
        if i == 1:
            os.environ['YEWD_BIN'] = os.environ['YEWD_BIN_PAIR']
            if KOGANYD:
                os.environ['YEWD_KOGANY'] = KOGANYD
        try:
            return start_node(i, self.options.tmpdir, self.node_args(i), binary=self.dd if i == 3 else None)
        finally:
            os.environ.pop('YEWD_BIN', None)
            os.environ.pop('YEWD_KOGANY', None)

    def setup_network(self, split=False):
        self.nodes = [self.start(i) for i in range(self.num_nodes)]
        self.live = list(range(self.num_nodes))
        for i in range(1, self.num_nodes):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False

    # --- recording -------------------------------------------------------------------------------------------------
    def call(self, step, i, method, *params, expect_error=None):
        """Call `method` on node i and record request and answer; expect_error: a text the refusal must contain."""
        t0 = time.time()
        row = {'step': step, 'node': NAMES[i], 'method': method, 'params': params}
        try:
            res = getattr(self.nodes[i], method)(*params)
            row['result'] = res
        except JSONRPCException as e:
            row['error'] = e.error
            row['ms'] = round((time.time() - t0) * 1000)
            self.calls.write(json.dumps(row, cls=Enc) + '\n')
            self.calls.flush()
            if expect_error is None:
                raise
            ok = expect_error in e.error['message']
            print('  %s %-8s %s %s: %s' % ('REFUSED' if ok else 'WRONG-REFUSAL', NAMES[i], method, step,
                                          e.error['message'][:120]))
            if not ok:
                self.defect(step, '%s on %s refused with %r, expected %r' % (method, NAMES[i], e.error['message'],
                                                                            expect_error))
            return e.error
        row['ms'] = round((time.time() - t0) * 1000)
        self.calls.write(json.dumps(row, cls=Enc) + '\n')
        self.calls.flush()
        if expect_error is not None:
            self.defect(step, '%s on %s accepted, expected a refusal %r' % (method, NAMES[i], expect_error))
        return res

    def defect(self, step, text):
        print('  DEFECT %s: %s' % (step, text))
        RESULTS['defects'].append({'step': step, 'text': text})

    def step_result(self, step, ok, note=''):
        RESULTS['steps'][step] = {'pass': bool(ok), 'note': note}
        print('STEP %s %s %s' % (step, 'PASS' if ok else 'FAIL', note))

    def sync(self):
        sync_blocks([self.nodes[i] for i in self.live])
        sync_mempools([self.nodes[i] for i in self.live])

    def drop_dd(self):
        """ycash-dd has no Bonsai and no multisig (release lines ycash6 and kogany): stop it before those steps."""
        if 3 in self.live:
            stop_node(self.nodes[3], 3)
            self.live.remove(3)
            print('  ycash-dd stopped before the multisig and Bonsai steps')

    def in_block(self, txid):
        return txid in self.nodes[0].getblock(self.nodes[0].getbestblockhash())['tx']

    def fee_of(self, raw):
        n0 = self.nodes[0]
        ins = sum(n0.getrawtransaction(v['txid'], 1)['vout'][v['vout']]['valueZat'] for v in raw['vin'])
        return ins - sum(o['valueZat'] for o in raw['vout'])

    def mine(self, n=1):
        self.nodes[0].generate(n)
        self.sync()

    def mine_to(self, h):
        self.mine(max(0, h - self.nodes[0].getblockcount()))

    def wait_op(self, i, opid):
        """The txid of a finished operation; self.op_secs = its execution_secs as the wallet reports it."""
        for _ in range(1200):
            st = self.nodes[i].z_getoperationstatus([opid])
            if st and st[0]['status'] in ('success', 'failed'):
                break
            time.sleep(0.05)
        st = self.nodes[i].z_getoperationresult([opid])[0]
        assert st['status'] == 'success', st
        self.op_secs = st.get('execution_secs')
        return st['result']['txid']

    # --- the run ---------------------------------------------------------------------------------------------------
    def run_test(self):
        self.mine_to(10)
        for s in STEPS:
            try:
                if s == 'dd':
                    self.drop_dd()
                    continue
                getattr(self, 'step%s' % s)()
            except Exception as e:           # a failed step is recorded; the others still run
                import traceback
                traceback.print_exc()
                self.step_result(s, False, 'exception: %r' % e)
        with open(os.path.join(OUT, 'results.json'), 'w') as f:
            json.dump(RESULTS, f, cls=Enc, indent=1)

    def wallets(self):
        return [i for i in range(self.num_nodes)]

    def step1(self):
        """pqfeatures before and from H_U on every node; the N-4 shapes of ycashd and yewd."""
        rec = {}
        h0 = self.nodes[0].getblockcount()
        assert h0 < H_U, h0
        for i in range(self.num_nodes):
            rec.setdefault('before', {})[NAMES[i]] = self.call('1', i, 'getblockchaininfo').get('pqfeatures')
        self.mine_to(H_U - 1)
        for i in range(self.num_nodes):
            rec.setdefault('use', {})[NAMES[i]] = self.call('1', i, 'getblockchaininfo').get('pqfeatures')
        with open(os.path.join(OUT, 'pqfeatures.json'), 'w') as f:
            json.dump(rec, f, indent=1)
        ok = True
        for phase in rec:
            ref = rec[phase][NAMES[0]]
            for n, v in rec[phase].items():
                if n == 'ycash-dd':
                    continue
                if v != ref:
                    ok = False
                    self.defect('1', 'pqfeatures %s: %s answers %s, ycashd-0 %s' % (phase, n, v, ref))
        if ref is None or not ref.get('multisig', {}).get('nextblock'):
            ok = False
            self.defect('1', 'pqfeatures at H_U-1 on ycashd-0 does not say multisig nextblock: %s' % ref)
        # N-4 on ycashd (node 2) and yewd (node 1): newkey, getkey, create, import, list
        shapes = {}
        for i in (2, 1):
            k = self.call('1', i, 'pqmultisig_newkey')
            g = self.call('1', i, 'pqmultisig_getkey', k['address'])
            shapes.setdefault(i, {})['newkey'] = shape(k)
            shapes[i]['getkey'] = shape(g)
        k0 = self.call('1', 0, 'pqmultisig_newkey')['address']
        k1 = self.call('1', 1, 'pqmultisig_newkey')['address']
        k2 = self.call('1', 2, 'pqmultisig_newkey')['address']
        for i in (2, 1):
            made = self.call('1', i, 'pqmultisig_create', 2, [k0, k1, k2])
            shapes[i]['create'] = shape(made)
            shapes[i]['import'] = shape(self.call('1', i, 'pqmultisig_import', made['record']))
            shapes[i]['list'] = shape(self.call('1', i, 'pqmultisig_list'))
        self.n4 = shapes
        for m in shapes[2]:
            if shapes[2][m] != shapes[1][m]:
                ok = False
                self.defect('1', 'N-4 %s: yewd shape %s differs from ycashd %s' % (m, shapes[1][m], shapes[2][m]))
        self.step_result('1', ok, 'N-1 recorded on %d nodes; N-4 newkey/getkey/create/import/list compared' %
                         self.num_nodes)

    def step2(self):
        """2-of-3: members node 0, 1, 2; each builds once, the other two sign and combine in both orders."""
        n = self.nodes
        self.mine_to(max(H_U, n[0].getblockcount()))
        keys = [self.call('2', i, 'pqmultisig_newkey')['address'] for i in range(3)]
        made = self.call('2', 2, 'pqmultisig_create', 2, keys)
        for i in range(3):
            self.call('2', i, 'pqmultisig_import', made['record'])
        addr = made['address']
        for _ in range(8):
            n[0].sendtoaddress(addr, Decimal('2'))
        self.mine()
        ok = True
        payee = n[2].getnewaddress()
        orders = [(0, 1, 2), (1, 0, 2), (2, 0, 1)]   # maker, then the two co-signers
        for maker, a, b in orders:
            for first, second in ((a, b), (b, a)):
                r = self.call('2', maker, 'pqmultisig_newtx', addr, [{'address': payee, 'amount': Decimal('0.25')}])
                for i in (first, second):
                    d = self.call('2', i, 'pqmultisig_decode', r['container'])
                    if d.get('amounts') != 'checked':
                        ok = False
                        self.defect('2', '%s decodes amounts %r' % (NAMES[i], d.get('amounts')))
                s1 = self.call('2', first, 'pqmultisig_sign', r['container'])
                s2 = self.call('2', second, 'pqmultisig_sign', r['container'])
                c = self.call('2', maker, 'pqmultisig_combine', [s1['container'], s2['container']])
                f = self.call('2', maker, 'pqmultisig_finalize', c['container'], True)
                txid = f.get('txid')
                sync_mempools([n[j] for j in self.live])
                self.mine()
                conf = 1 if txid and self.in_block(txid) else 0
                print('  2-of-3 built by %s, signed %s then %s: %s conf %s' % (NAMES[maker], NAMES[first],
                                                                              NAMES[second], txid, conf))
                ok = ok and conf >= 1
        # refusals (CL-4 and CL-13 on the node side)
        r = self.call('2', 2, 'pqmultisig_newtx', addr, [{'address': payee, 'amount': Decimal('0.1')}])
        s0 = self.call('2', 0, 'pqmultisig_sign', r['container'])
        self.call('2', 2, 'pqmultisig_finalize', s0['container'], True, expect_error='pqmultisig-incomplete')
        again = self.call('2', 0, 'pqmultisig_sign', s0['container'])     # same signer twice: nothing added
        self.call('2', 2, 'pqmultisig_decode', again['container'])
        self.call('2', 2, 'pqmultisig_finalize', again['container'], True, expect_error='pqmultisig-incomplete')
        other = self.call('2', 2, 'pqmultisig_newtx', addr, [{'address': payee, 'amount': Decimal('0.2')}])
        s_other = self.call('2', 1, 'pqmultisig_sign', other['container'])
        self.call('2', 2, 'pqmultisig_combine', [s0['container'], s_other['container']], expect_error='pqmultisig')
        lone = self.call('2', 2, 'pqmultisig_newkey')['address']
        made2 = self.call('2', 2, 'pqmultisig_create', 2, [lone, keys[0], keys[1]])
        self.call('2', 1, 'pqmultisig_newtx', made2['address'], [{'address': payee, 'amount': Decimal('0.1')}],
                  expect_error='pqmultisig-unknown-policy')
        short = self.call('2', 2, 'pqmultisig_newtx', addr, [{'address': payee, 'amount': Decimal('0.1')}],
                          {'expirydelta': 4})
        self.mine(5)
        self.call('2', 0, 'pqmultisig_sign', short['container'], expect_error='expir')
        self.call('2', 2, 'pqmultisig_create', 6, [self.call('2', 2, 'pqmultisig_newkey')['address']
                                                   for _ in range(6)], expect_error='pqmultisig-k-not-relayable')
        from pq_multisig_sign import Container   # ycash6 qa: the container editor (spec 4.4)
        r = self.call('2', 0, 'pqmultisig_newtx', addr, [{'address': payee, 'amount': Decimal('0.2')}])
        false = Container(r['container']).set_amount(0, int(Decimal(r['inputs'][0]['amount']) * 100000000) + 50000000).text()
        unknown = Container(r['container']).set_prevout_hash(0, bytes(range(32))).text()
        for i in (2, 1):
            self.call('2', i, 'pqmultisig_decode', false, expect_error='pqmultisig-amount-mismatch')
            self.call('2', i, 'pqmultisig_sign', false, expect_error='pqmultisig-amount-mismatch')
            self.call('2', i, 'pqmultisig_sign', unknown, expect_error='pqmultisig-amounts-unknown')
        # a wallet outside the set: a policy of three keys none of which yewd holds, imported into yewd (watch only)
        outside = [self.call('2', 0, 'pqmultisig_newkey')['address'], self.call('2', 2, 'pqmultisig_newkey')['address'],
                   self.call('2', 2, 'pqmultisig_newkey')['address']]
        made3 = self.call('2', 0, 'pqmultisig_create', 2, outside)
        for i in (0, 2, 1):
            self.call('2', i, 'pqmultisig_import', made3['record'])
        n[0].sendtoaddress(made3['address'], Decimal('1'))
        self.mine()
        r3 = self.call('2', 0, 'pqmultisig_newtx', made3['address'], [{'address': payee, 'amount': Decimal('0.1')}])
        self.call('2', 1, 'pqmultisig_sign', r3['container'], expect_error='pqmultisig-no-key')
        # a signature that is not the set's: one byte of node 0's signature changed, the checksum written again
        s3 = self.call('2', 0, 'pqmultisig_sign', r3['container'])
        bad = Container(s3['container'])
        bad.b[len(bad.b) - 32 - 64] ^= 0x01
        s3b = self.call('2', 2, 'pqmultisig_sign', r3['container'])
        self.call('2', 2, 'pqmultisig_combine', [bad.text(), s3b['container']], expect_error='pqmultisig-signature-invalid')
        self.call('2', 1, 'pqmultisig_combine', [bad.text(), s3b['container']], expect_error='pqmultisig-signature-invalid')
        # a locked wallet does not sign (ycashd; encryptwallet stops the node)
        n[2].encryptwallet('cl24pass')
        bitcoind_processes[2].wait()
        n[2] = start_node(2, self.options.tmpdir, self.node_args(2))
        connect_nodes_bi(n, 0, 2)
        self.sync()
        self.call('2', 2, 'pqmultisig_sign', r3['container'], expect_error='walletpassphrase')
        n[2].walletpassphrase('cl24pass', 100000)
        self.call('2', 2, 'pqmultisig_sign', r3['container'])
        self.addr2of3 = addr
        self.step_result('2', ok and not [x for x in RESULTS['defects'] if x['step'] == '2'],
                         '6 spends, every maker and order, ycashd and %s; seat 0 is ycashd-0' % NAMES[1])

    # --- the YEW light seat (step 2y) ------------------------------------------------------------------------------
    def start_lwd(self, port, name):
        """lightwalletd-dd on node 0 with its Yellowback service (gRPC at 127.0.0.1:port), for the YEW light wallet."""
        import subprocess
        conf = {}
        with open(os.path.join(self.options.tmpdir, 'node0', 'ycash.conf')) as f:
            for line in f:
                if '=' in line:
                    k, v = line.strip().split('=', 1)
                    conf[k] = v
        d = os.path.join(self.options.tmpdir, name)
        os.makedirs(d, exist_ok=True)
        return subprocess.Popen([os.environ['LWD_BIN'], '--rpcuser', conf['rpcuser'], '--rpcpassword', conf['rpcpassword'],
                                 '--rpchost', '127.0.0.1', '--rpcport', str(rpc_port(0)), '--no-tls-very-insecure',
                                 '--grpc-bind-addr', '127.0.0.1:%d' % port, '--http-bind-addr', '127.0.0.1:%d' % (port + 1),
                                 '--data-dir', d, '--log-file', os.path.join(d, 'lwd.log'), '--yellowback'])

    def lwd_height(self, port):
        import subprocess
        r = subprocess.run(['grpcurl', '-plaintext', '127.0.0.1:%d' % port,
                            'cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock'],
                           capture_output=True, text=True, timeout=60)
        try:
            return int(json.loads(r.stdout)['height'])
        except (ValueError, KeyError):
            return -1

    def wait_lwd(self, port):
        h = self.nodes[0].getblockcount()
        for _ in range(240):
            if self.lwd_height(port) >= h:
                return
            time.sleep(0.5)
        raise AssertionError('lightwalletd did not reach height %d' % h)

    def yew(self, step, *args, expect_error=None):
        """Run the YEW light wallet (yew-cli, the YEW core over lightwalletd-dd) and record call and answer."""
        import subprocess
        cmd = [os.environ['YEW_CLI'], '--server', '127.0.0.1:%d' % self.yew_port, '--plain', '--wallet', self.yew_wallet,
               '--network', 'regtest', '--seed-file', self.yew_seed, '--birthday', '1',
               '--multisig-height', str(H_U)] + list(args)
        t0 = time.time()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        row = {'step': step, 'node': 'yew-light', 'method': 'yew-cli ' + args[0], 'params': list(args[1:]),
               'ms': round((time.time() - t0) * 1000), 'exit': r.returncode}
        if r.returncode == 0:
            row['result'] = r.stdout
        else:
            row['error'] = {'message': (r.stderr + r.stdout).strip()}
        self.calls.write(json.dumps(row, cls=Enc) + '\n')
        self.calls.flush()
        if r.returncode != 0:
            msg = row['error']['message']
            if expect_error is None:
                raise AssertionError('yew-cli %s failed: %s' % (' '.join(args), msg))
            ok = expect_error in msg
            print('  %s yew-light yew-cli %s: %s' % ('REFUSED' if ok else 'WRONG-REFUSAL', args[0], msg[:120]))
            if not ok:
                self.defect(step, 'yew-cli %s refused with %r, expected %r' % (args[0], msg, expect_error))
            return None
        if expect_error is not None:
            self.defect(step, 'yew-cli %s accepted, expected a refusal %r' % (args[0], expect_error))
        return r.stdout

    def record_container(self, tag, kind, text):
        """A container of the YEW seat (kind new, signed or combined) as a calls.jsonl row."""
        row = {'step': '2y', 'node': 'yew-light', 'method': 'container', 'params': [tag, kind],
               'result': {'container': text}}
        self.calls.write(json.dumps(row) + '\n')
        self.calls.flush()

    def yew_file(self, name, text=None):
        """A container or record file of the YEW seat; with text, written first. Returns (path, text)."""
        path = os.path.join(self.yew_dir, name)
        if text is not None:
            with open(path, 'w') as f:
                f.write(text.strip() + '\n')
        with open(path) as f:
            return path, f.read().strip()

    def yed_on(self):
        """The YED attestor set (set_create on node 0), then every node restarted with it: lightwalletd-dd's
        Yellowback service, which the YEW light wallet reads, needs it."""
        n = self.nodes
        self.mine_to(max(VAULT_H + 101, n[0].getblockcount()))    # mature coinbases for the set's bond
        created = self.call('2y', 0, 'set_create', dict(ATTESTOR_SET_SPEC))
        self.mine()
        self.yed_args = ['-yellowbackattestorset=%s' % created['setid'], '-yellowbacksigmaref=0']
        for i in self.live:
            if i == 1:
                os.environ['YEWD_BIN'] = os.environ['YEWD_BIN_PAIR']
            try:
                stop_node(n[i], i)
            finally:
                os.environ.pop('YEWD_BIN', None)
        for i in self.live:
            n[i] = self.start(i)
        for i in self.live[1:]:
            connect_nodes_bi(n, 0, i)
        self.sync()

    def step2y(self):
        """2-of-3 with the YEW light wallet (yew-cli over lightwalletd-dd on node 0) in seat 0, yewd (node 1) and
        ycashd (node 2): each builds once, the other two sign, in both orders; mined by node 0."""
        n = self.nodes
        self.yed_on()
        self.mine_to(max(H_U, n[0].getblockcount()))
        self.yew_port = int(os.environ.get('YEW_LWD_PORT', '29591'))
        self.yew_dir = os.path.join(self.options.tmpdir, 'yew-light')
        os.makedirs(self.yew_dir, exist_ok=True)
        self.yew_wallet = os.path.join(self.yew_dir, 'wallet.sqlite')
        self.yew_seed = os.path.join(self.yew_dir, 'seed.txt')
        lwd = self.start_lwd(self.yew_port, 'lwd-yew')
        ok = True
        try:
            time.sleep(5)
            assert lwd.poll() is None, 'lightwalletd exited'
            self.wait_lwd(self.yew_port)
            self.yew('2y', 'new-seed', self.yew_seed)
            key0 = self.yew('2y', 'multisig-key').split()[0]
            keys = [key0] + [self.call('2y', i, 'pqmultisig_newkey')['address'] for i in (1, 2)]
            made = self.call('2y', 2, 'pqmultisig_create', 2, keys)
            record, _ = self.yew_file('account.json', json.dumps(made['record']))
            self.yew('2y', 'multisig-import', record)
            for i in (1, 2):
                self.call('2y', i, 'pqmultisig_import', made['record'])
            addr = made['address']
            for _ in range(8):
                n[0].sendtoaddress(addr, Decimal('2'))
            self.mine()
            self.wait_lwd(self.yew_port)
            listed = self.yew('2y', 'multisig-list')
            if addr not in listed or '16.' not in listed:
                ok = False
                self.defect('2y', 'the YEW light wallet does not show the 16 YEC of %s: %s' % (addr, listed[:300]))
            payee = n[2].getnewaddress()
            seat = 'Y'
            orders = [(seat, 1, 2), (1, seat, 2), (2, seat, 1)]
            spend = 0
            for maker, a, b in orders:
                for first, second in ((a, b), (b, a)):
                    spend += 1
                    tag = 's%d' % spend
                    # the maker builds
                    if maker == seat:
                        path, _ = self.yew_file(tag + '-new.txt', '')
                        self.yew('2y', 'multisig-new', addr, payee, '25000000', path)
                        _, container = self.yew_file(tag + '-new.txt')
                        self.record_container(tag, 'new', container)
                    else:
                        container = self.call('2y', maker, 'pqmultisig_newtx', addr,
                                              [{'address': payee, 'amount': Decimal('0.25')}])['container']
                    # both co-signers check and sign
                    signed = []
                    for i in (first, second):
                        if i == seat:
                            path, _ = self.yew_file('%s-yew.txt' % tag, container)
                            self.yew('2y', 'multisig-show', path)
                            self.yew('2y', 'multisig-sign', path, '--yes')
                            signed.append(self.yew_file('%s-yew.txt' % tag)[1])
                            self.record_container(tag, 'signed', signed[-1])
                        else:
                            d = self.call('2y', i, 'pqmultisig_decode', container)
                            if d.get('amounts') != 'checked':
                                ok = False
                                self.defect('2y', '%s decodes amounts %r' % (NAMES[i], d.get('amounts')))
                            signed.append(self.call('2y', i, 'pqmultisig_sign', container)['container'])
                    # the maker combines and sends
                    if maker == seat:
                        files = [self.yew_file('%s-c%d.txt' % (tag, j), t)[0] for j, t in enumerate(signed)]
                        out = os.path.join(self.yew_dir, tag + '-combined.txt')
                        self.yew('2y', 'multisig-combine', out, *files)
                        self.record_container(tag, 'combined', self.yew_file(tag + '-combined.txt')[1])
                        sent = self.yew('2y', 'multisig-send', out)
                        txid = sent.strip().split()[-1] if sent and 'sent ' in sent else None
                    else:
                        c = self.call('2y', maker, 'pqmultisig_combine', signed)
                        txid = self.call('2y', maker, 'pqmultisig_finalize', c['container'], True).get('txid')
                    sync_mempools([n[j] for j in self.live])
                    self.mine()
                    self.wait_lwd(self.yew_port)
                    conf = 1 if txid and self.in_block(txid) else 0
                    name = lambda i: 'yew-light' if i == seat else NAMES[i]
                    print('  2-of-3 built by %s, signed %s then %s: %s conf %s' % (name(maker), name(first),
                                                                                  name(second), txid, conf))
                    RESULTS.setdefault('yew_light', []).append({'spend': tag, 'maker': name(maker), 'first': name(first),
                                                                'second': name(second), 'txid': txid, 'conf': conf})
                    if not conf:
                        ok = False
                        self.defect('2y', 'spend %d (maker %s) not mined: %s' % (spend, name(maker), txid))
            # the YEW seat's refusals: a container whose amount is false, one whose coin is not on the chain
            from pq_multisig_sign import Container   # ycash6 qa: the container editor (spec 4.4)
            r = self.call('2y', 2, 'pqmultisig_newtx', addr, [{'address': payee, 'amount': Decimal('0.2')}])
            amount = int(Decimal(r['inputs'][0]['amount']) * 100000000)
            false, _ = self.yew_file('false.txt', Container(r['container']).set_amount(0, amount + 50000000).text())
            self.yew('2y', 'multisig-sign', false, '--yes', expect_error='pqmultisig-amount-mismatch')
            unknown, _ = self.yew_file('unknown.txt', Container(r['container']).set_prevout_hash(0, bytes(range(32))).text())
            self.yew('2y', 'multisig-sign', unknown, '--yes', expect_error='pqmultisig-amounts-unknown')
            self.yew('2y', 'multisig-list')
        finally:
            lwd.terminate()
            lwd.wait(30)
        self.step_result('2y', ok and not [x for x in RESULTS['defects'] if x['step'] == '2y'],
                         '6 spends with the YEW light wallet in seat 0, every maker and order')

    def fund_coins(self, i, scheme, count, amount=Decimal('0.1')):
        """count coins of one new post-quantum address of node i (scheme 'pq' Falcon, 'pqslh' SLH-DSA)."""
        addr = self.nodes[i].getnewaddress(scheme)
        outs = {addr: amount}
        for _ in range(count):
            self.nodes[0].sendmany('', outs)
        self.mine()
        return addr

    def step3(self):
        """Shared signatures: 1, 10, 50 coins, both schemes, from yewd (1) and ycashd (2)."""
        self.mine_to(max(H_U, self.nodes[0].getblockcount()))
        ok = True
        for i in (2, 1):
            for scheme in ('pq', 'pqslh'):
                for count in (1, 10, 50):
                    src = self.fund_coins(i, scheme, count)
                    dst = self.nodes[0].getnewaddress('pq')
                    t0 = time.time()
                    res = self.call('3', i, 'z_mergetoaddress', [src], dst, None, 0, None, None, 'NoPrivacy')
                    txid = self.wait_op(i, res['opid'])
                    secs = self.op_secs if self.op_secs is not None else time.time() - t0
                    sync_mempools(self.nodes)
                    raw = self.nodes[0].getrawtransaction(txid, 1)
                    size = len(raw['hex']) // 2
                    fee = self.fee_of(raw)
                    sigs = sum(1 for v in raw['vin'] if len(v.get('scriptSig', {}).get('hex', '')) > 200)
                    self.mine()
                    accepted = {NAMES[j]: txid in self.nodes[j].getblock(self.nodes[j].getbestblockhash())['tx']
                                for j in self.live}
                    row = {'op_secs_reported': self.op_secs is not None, 'wallet': NAMES[i], 'scheme': 'FN-DSA-512' if scheme == 'pq' else 'SLH-DSA-SHA2-128s',
                           'coins': count, 'bytes': size, 'fee': fee, 'signing_s': round(secs, 2),
                           'full_signatures': sigs, 'accepted': accepted, 'txid': txid}
                    RESULTS['sizes'].append(row)
                    print('  %(wallet)s %(scheme)s %(coins)d coins: %(bytes)d bytes fee %(fee)s %(signing_s)ss '
                          '%(full_signatures)d full signature(s) %(accepted)s' % row)
                    if sigs != 1 or not all(accepted.values()):
                        ok = False
                        self.defect('3', 'shared %s: %d full signatures, accepted %s' % (row['scheme'], sigs, accepted))
        # CL-18: yewd's size and fee equal ycashd's for each cell
        by = {}
        for r in RESULTS['sizes']:
            by.setdefault((r['scheme'], r['coins']), {})[r['wallet']] = (r['bytes'], r['fee'])
        for cell, w in by.items():
            if len(set(w.values())) != 1:
                ok = False
                self.defect('3', 'CL-18 size/fee differs for %s: %s' % (cell, w))
        self.step_result('3', ok, '12 merges recorded; node 1 backend %s' % RESULTS['backend'])

    def step4(self):
        """Bonsai: receive and spend on ycashd (2) and yewd (1); restore from the seed on ycashd 4; the limit shown."""
        n = self.nodes
        ok = True
        self.mine_to(max(H_U, n[0].getblockcount()))
        for i in (2, 1):
            a = self.call('4', i, 'getnewaddress', 'pqbonsai')
            v = self.call('4', i, 'validateaddress', a)
            print('  %s Bonsai %s scheme %s signatures %s' % (NAMES[i], a[:12], v.get('pqscheme'), v.get('pqsignatures')))
            if not a.startswith('rqb') or v.get('pqscheme') != 3 or 'pqsignatures' not in v:
                ok = False
                self.defect('4', '%s Bonsai address %s validate %s' % (NAMES[i], a, v))
            ok = self.bonsai_spend(i, a) and ok
        # restore: a wallet from a known phrase makes a Bonsai key, spends once, is wiped and restored from the phrase
        with open(os.path.join(REPO6, 'src', 'test', 'data', 'pq_wallet_vectors.json')) as f:
            phrase = json.load(f)['mnemonic']['phrase']
        pf = os.path.join(self.options.tmpdir, 'phrase4.txt')
        with open(pf, 'w') as f:
            f.write(phrase + '\n')
        initialize_datadir(self.options.tmpdir, 4)
        args4 = self.node_args(4) + ['-mnemonicfile=' + pf]
        n.append(start_node(4, self.options.tmpdir, args4))
        connect_nodes_bi(n, 0, 4)
        self.live.append(4)
        self.sync()
        a4 = self.call('4', 4, 'getnewaddress', 'pqbonsai')
        ok = self.bonsai_spend(4, a4) and ok
        stop_node(n[4], 4)
        d = os.path.join(self.options.tmpdir, 'node4', 'regtest')
        for name in ('wallet.dat', 'database', 'db.log'):
            p = os.path.join(d, name)
            if os.path.isdir(p):
                shutil.rmtree(p)
            elif os.path.exists(p):
                os.remove(p)
        n[4] = start_node(4, self.options.tmpdir, args4 + ['-rescan'])
        connect_nodes_bi(n, 0, 4)
        self.sync()
        a4r = self.call('4', 4, 'getnewaddress', 'pqbonsai')
        v4 = self.call('4', 4, 'validateaddress', a4)
        sig = v4.get('pqsignatures') or {}
        print('  restored ycashd-4: next Bonsai %s (first was %s), first key %s' % (a4r[:12], a4[:12], sig))
        if not v4.get('ismine') or sig.get('exact') is not False or (sig.get('used') or 0) < 1:
            ok = False
            self.defect('4', 'restore from the seed: validateaddress of the first Bonsai key %s' % v4)
        self.bonsai_addr = a4
        fees = {r['wallet']: (r['bytes'], r['fee']) for r in RESULTS['sizes'] if r['scheme'] == 'Bonsai'}
        if fees.get(NAMES[1]) != fees.get('ycashd-2'):
            ok = False
            self.defect('4', 'CL-18 Bonsai merge of 3 coins: %s %s, ycashd %s (bytes, fee)' % (NAMES[1], fees.get(NAMES[1]),
                                                                                             fees.get('ycashd-2')))
        if sig.get('used') != 1 + 1024:
            self.defect('4', 'restore: the first Bonsai key counts %s after one signature on the chain; '
                        'bonsai.md BZ-4 step 4 says chain count + 1,024 = 1,025' % sig.get('used'))
        self.step_result('4', ok, 'receive + spend on ycashd and yewd; restore on ycashd-4; limit field shown '
                         '(the half-limit warning needs a test limit, not reachable on a node)')

    def bonsai_spend(self, i, a):
        n = self.nodes
        for _ in range(3):
            n[0].sendtoaddress(a, Decimal('0.5'))
        self.mine()
        dst = n[0].getnewaddress()
        t0 = time.time()
        res = self.call('4', i, 'z_mergetoaddress', [a], dst, None, 0, None, None, 'NoPrivacy')
        txid = self.wait_op(i, res['opid'])
        secs = self.op_secs if self.op_secs is not None else time.time() - t0
        sync_mempools([n[j] for j in self.live])
        raw = n[0].getrawtransaction(txid, 1)
        fee = self.fee_of(raw)
        self.mine()
        used = (self.call('4', i, 'validateaddress', a).get('pqsignatures') or {}).get('used')
        size = len(raw['hex']) // 2
        print('  %s Bonsai spend of 3 coins %s: %d bytes fee %s %.2fs, signatures used %s' % (NAMES[i], txid, size, fee,
                                                                                         secs, used))
        RESULTS['sizes'].append({'wallet': NAMES[i], 'scheme': 'Bonsai', 'coins': 3, 'bytes': size, 'fee': fee,
                                 'signing_s': round(secs, 2), 'full_signatures': 1, 'accepted': self.in_block(txid),
                                 'txid': txid})
        if used != 1 or not self.in_block(txid):
            self.defect('4', '%s Bonsai spend: signature count %s, mined %s' % (NAMES[i], used, self.in_block(txid)))
            return False
        return True

    def step5(self):
        """Six quick sends on each node wallet and yewd, mined in one block."""
        ok = True
        for i in self.live:
            if i != 0:
                self.nodes[0].sendtoaddress(self.nodes[i].getnewaddress(), Decimal('5'))
        self.mine()
        for i in self.live:
            dst = self.nodes[0].getnewaddress()
            t0 = time.time()
            txids = []
            for k in range(6):
                try:
                    txids.append(self.call('5', i, 'sendtoaddress', dst, Decimal('0.1')))
                except JSONRPCException as e:      # recorded by call(); the node's next sends are not tried
                    ok = False
                    self.defect('5', '%s send %d of 6 refused: %s' % (NAMES[i], k + 1, e.error['message']))
                    break
            secs = time.time() - t0
            # what each mempool holds of the sends after up to 20 s of relay is measured rather than asserted
            # (koganyd keeps at most 3 transactions of one unconfirmed chain: zakurad mempool verified_set.rs)
            for _ in range(100):
                held = {NAMES[j]: len(set(txids) & set(self.nodes[j].getrawmempool())) for j in self.live}
                if all(v == len(txids) for v in held.values()):
                    break
                time.sleep(0.2)
            self.nodes[0].generate(1)
            sync_blocks([self.nodes[j] for j in self.live])
            conf = [1 if self.in_block(t) else 0 for t in txids]
            print('  %s six sends in %.2fs, confirmations %s, held in the mempools %s' % (NAMES[i], secs, conf, held))
            RESULTS.setdefault('sends', []).append({'wallet': NAMES[i], 'sent': len(txids), 'mined': sum(conf),
                                                    'held': held})
            ok = ok and len(conf) == 6 and all(c >= 1 for c in conf)
            if any(v != len(txids) for v in held.values()):
                ok = False
                self.defect('5', '%s sends: mempools held %s of %d' % (NAMES[i], held, len(txids)))
        self.step_result('5', ok, 'six sendtoaddress per wallet, one block')

    def step6(self):
        """CL-23e: a miner paid at rqb... (getcoinbasetemplatefor), rqk... refused; N-2 (CL-22): the address index of
        node 0 answers for a multisig and a Bonsai address."""
        n0 = self.nodes[0]
        ok = True
        rqb = self.call('6', 2, 'getnewaddress', 'pqbonsai')
        gbt = n0.getblocktemplate()
        ref = {'previousblockhash': gbt['previousblockhash'], 'txids': [t['hash'] for t in gbt['transactions']]}
        res = self.call('6', 0, 'getcoinbasetemplatefor', rqb, ref)
        ok = ok and 'data' in res
        if getattr(self, 'addr2of3', None):
            self.call('6', 0, 'getcoinbasetemplatefor', self.addr2of3, ref, expect_error='multisig')
        n0.generate(1)
        self.sync()
        for a in [x for x in (getattr(self, 'addr2of3', None), getattr(self, 'bonsai_addr', None)) if x]:
            u = self.call('6', 0, 'getaddressutxos', {'addresses': [a]})
            t = self.call('6', 0, 'getaddresstxids', {'addresses': [a]})
            b = self.call('6', 0, 'getaddressbalance', {'addresses': [a]})
            print('  N-2 %s: %d utxos, %d txids, balance %s received %s' % (a[:12], len(u), len(t), b.get('balance'),
                                                                          b.get('received')))
            if not t or not b.get('received'):
                ok = False
                self.defect('6', 'address index has nothing for %s (txids %s, balance %s)' % (a, t, b))
        if os.environ.get('LWD_BIN'):
            ok = self.lightwalletd_leg() and ok
        self.step_result('6', ok, 'CL-23e template for rqb..., rqk... refused; N-2 lookups on node 0; CL-22 with LWD_BIN')

    def lightwalletd_leg(self):
        """CL-22: lightwalletd-dd's GetAddressUtxos and GetTaddressTxids answer for rqk... and rqb... (grpcurl)."""
        import subprocess
        conf = {}
        with open(os.path.join(self.options.tmpdir, 'node0', 'ycash.conf')) as f:
            for line in f:
                if '=' in line:
                    k, v = line.strip().split('=', 1)
                    conf[k] = v
        port = int(os.environ.get('LWD_PORT', '29571'))
        d = os.path.join(self.options.tmpdir, 'lwd')
        os.makedirs(d, exist_ok=True)
        lwd = subprocess.Popen([os.environ['LWD_BIN'], '--rpcuser', conf['rpcuser'], '--rpcpassword', conf['rpcpassword'],
                                '--rpchost', '127.0.0.1', '--rpcport', str(rpc_port(0)), '--no-tls-very-insecure',
                                '--grpc-bind-addr', '127.0.0.1:%d' % port, '--http-bind-addr', '127.0.0.1:%d' % (port + 1),
                                '--data-dir', d, '--log-file', os.path.join(d, 'lwd.log')])
        ok = True
        try:
            time.sleep(8)
            assert lwd.poll() is None, 'lightwalletd exited'
            h = self.nodes[0].getblockcount()
            for a in (self.addr2of3, self.bonsai_addr):
                for method, body in (('GetAddressUtxos', {'addresses': [a], 'startHeight': 0}),
                                     ('GetTaddressTxids', {'address': a, 'range': {'start': {'height': 1},
                                                                                   'end': {'height': h}}})):
                    r = subprocess.run(['grpcurl', '-plaintext', '-d', json.dumps(body), '127.0.0.1:%d' % port,
                                        'cash.z.wallet.sdk.rpc.CompactTxStreamer/' + method],
                                       capture_output=True, text=True, timeout=120)
                    out = (r.stdout + r.stderr).strip()
                    count = out.count('"txid"') if method == 'GetAddressUtxos' else out.count('"data"')
                    row = {'step': '6', 'node': 'lightwalletd', 'method': method, 'params': body,
                           'exit': r.returncode, 'answer_items': count, 'answer_head': out[:400]}
                    want = len(self.nodes[0].getaddressutxos({'addresses': [a]})) if method == 'GetAddressUtxos' else \
                        len(self.nodes[0].getaddresstxids({'addresses': [a]}))
                    row['node_items'] = want
                    if r.returncode != 0 or count != want:
                        ok = False
                        self.defect('6', 'CL-22 lightwalletd %s for %s: exit %d, %d items, node %d: %s' % (
                            method, a, r.returncode, count, want, out[:200]))
                    self.calls.write(json.dumps(row) + '\n')
                    print('  CL-22 %s %s: exit %d, %d items (node %d)' % (method, a[:12], r.returncode, count, want))
        finally:
            lwd.terminate()
            lwd.wait(30)
        return ok


if __name__ == '__main__':
    CL24().main()
