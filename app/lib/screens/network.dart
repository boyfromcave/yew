// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Settings › This network (UX plan §2, P5): what the connected network supports, from the core's
// feature model (AppState.features) for the block after the last sync. The one place that names
// what is not on this network. Bonsai is left out on mainnet, never listed as coming.
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';
import '../state/app_scope.dart';
import '../theme.dart';

/// The state line of one feature: active (since its height), scheduled (from its height), or not
/// on this network.
String featureStateLine(FeatureInfo f) {
  final h = f.height;
  switch (f.state) {
    case FeatureState.active:
      return h == null || h <= 1 ? 'Active' : 'Active since block $h';
    case FeatureState.scheduled:
      return h == null ? 'Scheduled' : 'Scheduled: from block $h';
    case FeatureState.off:
    case FeatureState.unavailable:
      return 'Not on this network';
  }
}

/// One row of the page: its key, its name and its state line.
typedef NetworkRow = ({String key, String name, String state, bool active});

/// The rows for [f] on [network], in the order of the UX plan's §2 table.
List<NetworkRow> networkRows(NetworkFeatures f, NetworkId network) {
  NetworkRow of(String key, String name, FeatureInfo i) => (key: key, name: name, state: featureStateLine(i), active: i.state == FeatureState.active);
  final nd = f.saplingNoDeposit;
  final ndHeight = nd.height;
  final sapling = switch (nd.state) {
    FeatureState.active => 'Active · receives from private (Sapling) addresses only since block $ndHeight',
    FeatureState.scheduled => 'Active · from block $ndHeight receives from private (Sapling) addresses only',
    _ => 'Active',
  };
  return [
    (key: 'sapling', name: 'Private (Sapling)', state: sapling, active: true),
    (key: 'legacy', name: 'Legacy (transparent)', state: 'Active', active: true),
    of('falcon', 'Falcon (FN-DSA-512)', f.falcon),
    of('slhdsa', 'SLH-DSA', f.slhDsa),
    if (network != NetworkId.mainnet && f.bonsai.state != FeatureState.unavailable) of('bonsai', 'Bonsai (test networks only)', f.bonsai),
    of('multisig', 'Shared address', f.multisig),
    of('sharedsignatures', 'Shared signatures', f.sharedSignatures),
    of('saplingnodeposit', 'Sapling no-deposit', nd),
    of('coinbasestep1', 'Post-quantum mining rewards, step 1', f.coinbaseStep1),
    of('coinbasestep2', 'Post-quantum mining rewards, step 2', f.coinbaseStep2),
    of('vault', 'Vaults', f.vault),
    (key: 'yed', name: 'YED (Yellowback)', state: f.yedArmed ? 'Armed' : 'Not armed', active: f.yedArmed),
  ];
}

class NetworkScreen extends StatelessWidget {
  const NetworkScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final f = app.features;
    return Scaffold(
      appBar: AppBar(title: const Text('This network')),
      body: ListView(
        children: [
          ListTile(
            key: const Key('network-head'),
            title: Text(app.settings.network.name),
            subtitle: Text(f == null ? 'Not synced yet: sync to see what this network supports.' : 'As of block ${f.nextHeight}, the next block'),
          ),
          if (f != null)
            for (final r in networkRows(f, app.settings.network))
              ListTile(
                key: Key('network-${r.key}'),
                dense: true,
                leading: Icon(r.active ? Icons.check_circle_outline_rounded : Icons.radio_button_unchecked_rounded, color: r.active ? c.yec : c.pending),
                title: Text(r.name),
                subtitle: Text(r.state, style: t.bodySmall),
              ),
        ],
      ),
    );
  }
}
