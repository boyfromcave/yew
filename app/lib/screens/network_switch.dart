// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Settings → Network: mainnet or testnet (regtest in debug builds). Each network keeps its own
// wallet from the same recovery phrase (the core's `yew-<chain>.sqlite`, its own server and
// sync state); the first switch to a network asks for its server and birthday.
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';
import '../state/app_scope.dart';
import '../state/secrets.dart';
import '../theme.dart';

String networkLabel(NetworkId n) => switch (n) {
  NetworkId.mainnet => 'Mainnet',
  NetworkId.testnet => 'Testnet',
  NetworkId.regtest => 'Regtest',
};

/// The networks offered: regtest only in debug builds (or when it is the one open).
List<NetworkId> offeredNetworks(NetworkId current) => [
  NetworkId.mainnet,
  NetworkId.testnet,
  if (kDebugMode || current == NetworkId.regtest) NetworkId.regtest,
];

/// Shown on Home whenever the wallet is not on mainnet.
class NetworkBadge extends StatelessWidget {
  const NetworkBadge({super.key, required this.network});

  final NetworkId network;

  @override
  Widget build(BuildContext context) {
    final c = yewColors(context);
    return Container(
      key: const Key('network-badge'),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(color: c.pending.withValues(alpha: 0.18), borderRadius: BorderRadius.circular(8)),
      child: Text(networkLabel(network), style: Theme.of(context).textTheme.labelMedium?.copyWith(color: c.pending, fontWeight: FontWeight.w700)),
    );
  }
}

class NetworkSwitchScreen extends StatefulWidget {
  const NetworkSwitchScreen({super.key});

  @override
  State<NetworkSwitchScreen> createState() => _NetworkSwitchScreenState();
}

class _NetworkSwitchScreenState extends State<NetworkSwitchScreen> {
  final _server = TextEditingController();
  final _birthday = TextEditingController();
  NetworkId? _target;
  bool _plain = false;
  bool _busy = false;
  String? _error;
  String? _progress;

  @override
  void dispose() {
    _server.dispose();
    _birthday.dispose();
    super.dispose();
  }

  Future<void> _choose(NetworkId n) async {
    final app = AppScope.read(context);
    if (n == app.settings.network) return;
    if (app.settings.profiles.containsKey(n.name)) {
      await _switch(n, null);
      return;
    }
    final defaults = app.api.defaultServers(network: n);
    setState(() {
      _target = n;
      _error = null;
      _server.text = defaults.isEmpty ? '' : defaults.first.address;
      _plain = defaults.isEmpty ? false : defaults.first.plain;
      _birthday.clear();
    });
  }

  /// First time on [_target]: empty = start from now (the server's latest block, as for a new
  /// seed); an earlier block looks back for coins this phrase already holds there.
  Future<void> _createFirst() async {
    final app = AppScope.read(context);
    final n = _target!;
    final server = _server.text.trim();
    if (server.isEmpty) {
      setState(() => _error = 'Enter a server (host:port)');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    var birthday = int.tryParse(_birthday.text.trim());
    if (birthday == null) {
      try {
        birthday = (await app.api.probeServer(server: server, plain: _plain, network: n)).tip;
      } catch (e) {
        setState(() {
          _busy = false;
          _error = messageOf(e);
        });
        return;
      }
    }
    await _switch(n, NetworkProfile(server: server, plain: _plain, birthday: birthday));
  }

  Future<void> _switch(NetworkId n, NetworkProfile? first) async {
    final app = AppScope.read(context);
    final nav = Navigator.of(context);
    setState(() {
      _busy = true;
      _error = null;
      _progress = 'Switching to ${networkLabel(n)}…';
    });
    final err = await app.switchNetwork(n, first: first);
    if (err == null) {
      nav.popUntil((r) => r.isFirst);
      app.sync();
      return;
    }
    if (mounted) {
      setState(() {
        _busy = false;
        _progress = null;
        _error = err;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final c = yewColors(context);
    final current = app.settings.network;
    final target = _target;
    return Scaffold(
      appBar: AppBar(title: const Text('Network')),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(20, 8, 20, 32),
        children: [
          const Text('Each network has its own wallet from the same recovery phrase. Switching keeps the other network\'s wallet, server and sync as they are.'),
          const SizedBox(height: 8),
          for (final n in offeredNetworks(current))
            ListTile(
              key: Key('network-${n.name}'),
              contentPadding: EdgeInsets.zero,
              enabled: !_busy,
              leading: Icon(n == current ? Icons.radio_button_checked : Icons.radio_button_unchecked),
              title: Text(networkLabel(n)),
              subtitle: Text(n == current
                  ? 'Open now'
                  : app.settings.profiles.containsKey(n.name)
                  ? 'Opened before · ${app.settings.profiles[n.name]!.server}'
                  : 'Not opened yet'),
              onTap: () => _choose(n),
            ),
          if (target != null) ...[
            const Divider(),
            Text('First time on ${networkLabel(target)}', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            TextField(
              key: const Key('switch-server'),
              controller: _server,
              autocorrect: false,
              decoration: const InputDecoration(labelText: 'Server (host:port)'),
            ),
            if (target == NetworkId.regtest)
              SwitchListTile(
                key: const Key('switch-plain'),
                value: _plain,
                onChanged: (v) => setState(() => _plain = v),
                title: const Text('Plain connection (no TLS; regtest only)'),
                contentPadding: EdgeInsets.zero,
              ),
            TextField(
              key: const Key('switch-birthday'),
              controller: _birthday,
              keyboardType: TextInputType.number,
              decoration: const InputDecoration(
                labelText: 'Look for coins from block (optional)',
                helperText: 'Leave empty to start from now. Enter an earlier block if this phrase already holds coins on this network.',
                helperMaxLines: 2,
              ),
            ),
            const SizedBox(height: 16),
            FilledButton(key: const Key('switch-go'), onPressed: _busy ? null : _createFirst, child: Text(_busy ? 'Opening…' : 'Open ${networkLabel(target)}')),
          ],
          if (_progress != null)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Row(key: const Key('switch-progress'), children: [const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)), const SizedBox(width: 12), Text(_progress!)]),
            ),
          if (_error != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(_error!, key: const Key('switch-error'), style: TextStyle(color: c.danger))),
        ],
      ),
    );
  }
}
