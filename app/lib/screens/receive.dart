// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Receive (plan §5.1; yew-shielded plan §3): one QR. The private `ys1…` address by default once
// the private balance has synced; a toggle to the public `s…` address and to the YED `yb…`
// form; copy; "new address" (a new private address on the private tab). Where the server offers
// Yellowback, a post-quantum tab (beta2 D-8, D-9) shows the receive key's FN-DSA-512 `sqf…` or
// SLH-DSA `sqs…` address, the scheme named beside the prefix. beta7: a Bonsai tab on the test
// networks once Bonsai is in use (never on mainnet), and a Shared tab with the shared address whose
// account file was saved (none is shown before).
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';
import '../state/app_scope.dart';
import '../theme.dart';
import '../widgets/address_qr.dart';

class ReceiveScreen extends StatefulWidget {
  const ReceiveScreen({super.key, this.kind});

  /// Open on this tab (Mint / Send YED: the YED form); null = private once synced, else YED.
  final ReceiveKind? kind;

  @override
  State<ReceiveScreen> createState() => _ReceiveScreenState();
}

/// The tab label of a Bonsai address (§2.3 wording).
const String bonsaiLabel = 'Bonsai (test networks only)';

class _ReceiveScreenState extends State<ReceiveScreen> {
  ReceiveKind? _kind;
  AddressPair? _bonsai;
  AddressPair? _shared;
  String _sharedTitle = '';

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _loadBeta7());
  }

  /// The Bonsai address only where Bonsai is in use and the network is not mainnet; the shared
  /// address only once its account file was saved.
  Future<void> _loadBeta7() async {
    final app = AppScope.read(context);
    AddressPair? bonsai;
    AddressPair? shared;
    var title = '';
    try {
      final f = await app.api.pqFeatures();
      if (app.settings.network != NetworkId.mainnet && f.bonsai.state == FeatureState.active) {
        bonsai = await app.api.receiveAddress(kind: ReceiveKind.pqBonsai, fresh: false);
      }
      final saved = (await app.api.multisigAccounts()).where((a) => a.saved && a.address.isNotEmpty).toList();
      if (saved.isNotEmpty) {
        final a = saved.last;
        title = 'Shared address (${a.k} of ${a.n})';
        shared = AddressPair(ye: '', s: '', path: '${a.k} of the ${a.n} key holders must sign', coveredBySeed: false, address: a.address, kind: ReceiveKind.multisig);
      }
    } catch (_) {
      // a locked wallet or an older store: the tabs stay hidden
    }
    if (!mounted) return;
    setState(() {
      _bonsai = bonsai;
      _shared = shared;
      _sharedTitle = title;
    });
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final a = app.receive;
    final z = app.receivePrivate;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final kind = _kind ?? widget.kind ?? (z != null && app.balances.shieldedScannedHeight > 0 ? ReceiveKind.shielded : ReceiveKind.yed);
    final private = kind == ReceiveKind.shielded;
    final pqF = app.receivePqFalcon;
    final pqS = app.receivePqSlh;
    final hasPq = pqF != null || pqS != null;
    final pq = kind == ReceiveKind.pqFalcon || kind == ReceiveKind.pqSlh;
    final String? data = switch (kind) {
      ReceiveKind.shielded => z?.address,
      ReceiveKind.transparent => a?.s,
      ReceiveKind.yed => a?.ye,
      ReceiveKind.pqFalcon => pqF?.address,
      ReceiveKind.pqSlh => pqS?.address,
      ReceiveKind.pqBonsai => _bonsai?.address,
      ReceiveKind.multisig => _shared?.address,
    };
    return Scaffold(
      appBar: AppBar(title: const Text('Receive')),
      body: SafeArea(
        child: a == null
            ? const Center(child: CircularProgressIndicator())
            : ListView(
                padding: const EdgeInsets.fromLTRB(24, 8, 24, 32),
                children: [
                  Center(
                    child: SegmentedButton<ReceiveKind>(
                      key: const Key('form-toggle'),
                      segments: [
                        if (z != null) const ButtonSegment(value: ReceiveKind.shielded, label: Text('Private'), icon: Icon(Icons.lock_rounded)),
                        const ButtonSegment(value: ReceiveKind.transparent, label: Text('Public')),
                        const ButtonSegment(value: ReceiveKind.yed, label: Text('YED')),
                        if (hasPq) ButtonSegment(value: pqF != null ? ReceiveKind.pqFalcon : ReceiveKind.pqSlh, label: const Text('PQ'), icon: const Icon(Icons.shield_outlined)),
                        if (_bonsai != null) const ButtonSegment(value: ReceiveKind.pqBonsai, label: Text('Bonsai'), icon: Icon(Icons.park_outlined)),
                        if (_shared != null) const ButtonSegment(value: ReceiveKind.multisig, label: Text('Shared'), icon: Icon(Icons.groups_outlined)),
                      ],
                      selected: {pq ? (pqF != null ? ReceiveKind.pqFalcon : ReceiveKind.pqSlh) : kind},
                      onSelectionChanged: (s) => setState(() => _kind = s.first),
                    ),
                  ),
                  if (pq) ...[
                    const SizedBox(height: 12),
                    Center(
                      child: SegmentedButton<ReceiveKind>(
                        key: const Key('pq-scheme'),
                        segments: [
                          if (pqF != null) const ButtonSegment(value: ReceiveKind.pqFalcon, label: Text('FN-DSA-512 · sqf…')),
                          if (pqS != null) const ButtonSegment(value: ReceiveKind.pqSlh, label: Text('SLH-DSA · sqs…')),
                        ],
                        selected: {kind},
                        onSelectionChanged: (s) => setState(() => _kind = s.first),
                      ),
                    ),
                  ],
                  const SizedBox(height: 20),
                  if (data != null)
                    AddressQr(
                      data: data,
                      caption: switch (kind) {
                        ReceiveKind.shielded => 'Send YEC here privately. The amount and any message are hidden on the chain.',
                        ReceiveKind.transparent => 'Your public Ycash address, for any Ycash wallet (YecWallet, Ywallet).',
                        ReceiveKind.yed => a.ye.length == 53
                            ? 'Send YED here: your post-quantum (Falcon) YED address. YED only: send YEC to your public address.'
                            : 'Send YED or YEC here: the same key as your public address. A vault-owner address (53 characters) is never a receive address.',
                        ReceiveKind.pqFalcon =>
                          'Send YEC here: your post-quantum FN-DSA-512 (Falcon) address. YEC only, public on the chain. Spending from it signs with a ~1.6 KB signature.',
                        ReceiveKind.pqSlh =>
                          'Send YEC here: your post-quantum SLH-DSA address. YEC only, public on the chain. Spending from it signs with a ~7.9 KB signature, so its fees are the largest and signing is slower.',
                        ReceiveKind.pqBonsai => '$bonsaiLabel. Send YEC here: YEC only, public on the chain. Each Bonsai key can make a limited number of signatures.',
                        ReceiveKind.multisig => '$_sharedTitle. YEC only, public on the chain: ${_shared?.path ?? ''} to spend it.',
                      },
                    ),
                  if (pq || kind == ReceiveKind.pqBonsai || kind == ReceiveKind.multisig) ...[
                    const SizedBox(height: 12),
                    Text(
                      'Not for mining payouts: a mining reward paid here can only be moved by shielding it at the exact amount after 101 confirmations. Pay mining rewards to a ycashd or yewd wallet address instead.',
                      key: const Key('pq-mining-warning'),
                      textAlign: TextAlign.center,
                      style: t.bodySmall?.copyWith(color: c.danger),
                    ),
                  ],
                  const SizedBox(height: 16),
                  if (!private) Text(pq ? ((kind == ReceiveKind.pqFalcon ? pqF : pqS)?.path ?? '') : kind == ReceiveKind.pqBonsai ? (_bonsai?.path ?? '') : kind == ReceiveKind.multisig ? _sharedTitle : a.path, textAlign: TextAlign.center, style: t.bodySmall?.copyWith(color: c.pending)),
                  const SizedBox(height: 16),
                  if (kind != ReceiveKind.multisig) TextButton.icon(
                    key: const Key('new-address'),
                    onPressed: private ? app.newPrivateAddress : app.newReceiveAddress,
                    icon: const Icon(Icons.refresh_rounded),
                    label: Text(private ? 'New private address' : 'New address'),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    private
                        ? 'Every private address reaches the same private balance, and they cannot be linked to each other.'
                        : 'Everything received here is public on the chain. A new address for each payer keeps them from being linked.',
                    textAlign: TextAlign.center,
                    style: t.bodySmall,
                  ),
                ],
              ),
      ),
    );
  }
}
