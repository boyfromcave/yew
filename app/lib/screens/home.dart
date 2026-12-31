// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Home (plan §1.1, §5.1; UX plan §4), kept simple (lead architect, 2026-12-30): one YEC total,
// Send and Receive, then Move, Details and Shared as small links, then one line per place that
// holds YEC (Quantum-safe, Shared, Private, Older address; none at 0). Scheme names, the YED fee
// reserve and the other notes are on the details screen (balance_detail.dart). The YED card and
// the price line only where YED is armed (D2). A Bonsai key under half its signatures left gets one
// short warning line here and on the details screen.
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';

import '../format.dart';
import '../state/app_scope.dart';
import '../theme.dart';
import '../widgets/balance_card.dart';
import '../widgets/balance_places.dart';
import '../widgets/claim_warning.dart';
import '../widgets/mining_rewards.dart';
import '../widgets/move_sheet.dart';
import 'balance_detail.dart';
import 'multisig/multisig_screen.dart';
import 'network_switch.dart';
import 'receive.dart';
import 'send.dart';
import 'settings.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  PqFeatures? _features;
  List<MultisigAccountInfo> _accounts = const [];
  List<BonsaiKeyInfo> _bonsaiKeys = const [];
  int? _loadedAt;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final app = AppScope.read(context);
      if (app.unlocked && !app.syncing) app.sync();
    });
  }

  /// The feature states, shared addresses and Bonsai keys, read again after each sync.
  Future<void> _loadBeta7(int height) async {
    _loadedAt = height;
    final api = AppScope.read(context).api;
    try {
      final f = await api.pqFeatures();
      final a = await api.multisigAccounts();
      final k = await api.bonsaiKeys();
      if (mounted) setState(() { _features = f; _accounts = a; _bonsaiKeys = k; });
    } catch (_) {
      // locked or not synced yet: the entries stay hidden
    }
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final b = app.balances;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    if (app.unlocked && _loadedAt != b.syncHeight) {
      final h = b.syncHeight;
      WidgetsBinding.instance.addPostFrameCallback((_) => _loadBeta7(h));
    }
    final mainnet = app.settings.network == NetworkId.mainnet;
    final showShared = _features?.multisig.state == FeatureState.active || _accounts.isNotEmpty;
    final showBonsai = !mainnet && (_features?.bonsai.state == FeatureState.active || _bonsaiKeys.isNotEmpty);
    final pendingZat = b.yecPendingZat + b.yecShieldedPendingZat;
    final places = balancePlaces(b, publicZat: app.publicYecZat);
    final bonsaiLowLeft = mainnet ? null : bonsaiLow(_bonsaiKeys);
    final bigButton = FilledButton.styleFrom(minimumSize: const Size.fromHeight(56), textStyle: t.titleMedium);
    void openDetails() => Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => BalanceDetailScreen(shared: _accounts.isNotEmpty, bonsaiKeys: _bonsaiKeys, showBonsaiKeys: showBonsai),
      ),
    );
    return Scaffold(
      appBar: AppBar(
        title: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              'YEW',
              style: t.titleLarge?.copyWith(
                color: app.yedArmed ? c.yed : c.yec,
                fontWeight: FontWeight.w700,
              ),
            ),
            if (!mainnet) ...[const SizedBox(width: 8), NetworkBadge(network: app.settings.network)],
          ],
        ),
        actions: [
          IconButton(
            key: const Key('sync'),
            tooltip: app.syncing ? app.syncMessage : 'Sync now',
            onPressed: app.syncing ? null : app.sync,
            icon: app.syncing
                ? const SizedBox(
                    width: 20,
                    height: 20,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.sync_rounded),
          ),
          IconButton(
            key: const Key('lock-now'),
            tooltip: 'Lock',
            onPressed: app.lockAndReset,
            icon: const Icon(Icons.lock_outline_rounded),
          ),
          IconButton(
            key: const Key('settings'),
            tooltip: 'Settings',
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const SettingsScreen()),
            ),
            icon: const Icon(Icons.settings_outlined),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: app.sync,
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
          children: [
            ClaimWarningBanner(vaults: app.vaults),
            BalanceCard(
              key: const Key('yec-card'),
              title: 'Your balance',
              amount: formatYec(app.totalYecZat + b.yecMultisigZat),
              unit: 'YEC',
              accent: c.yec,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (pendingZat > 0)
                    Text('+ ${formatYec(pendingZat)} YEC on the way', key: const Key('yec-pending'), style: t.bodyMedium?.copyWith(color: c.pending)),
                  Text(
                    app.syncing
                        ? '${app.syncMessage} · ${app.syncPercent}%'
                        : app.behindNote.isNotEmpty
                        ? 'Server is behind'
                        : (b.syncHeight > 0 ? 'Up to date' : 'Not synced yet'),
                    key: const Key('sync-state'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: t.bodySmall?.copyWith(color: c.pending),
                  ),
                  // the balance may be short: said, never a silent 0
                  for (final (key, s) in [
                    if (app.behindNote.isNotEmpty) (const Key('server-behind'), app.behindNote),
                    if (app.pqUnindexed) (const Key('pq-unindexed'), app.api.pqUnindexedNote()),
                    if (app.historyNote.isNotEmpty) (const Key('history-unchecked'), app.historyNote),
                  ])
                    Text(s, key: key, style: t.bodySmall?.copyWith(color: c.pending)),
                  if (bonsaiLowLeft != null)
                    Text('Bonsai: few signatures left. See details.', key: const Key('bonsai-low-home'), style: t.bodySmall?.copyWith(color: c.danger)),
                ],
              ),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Expanded(
                  child: FilledButton.icon(
                    key: const Key('send'),
                    style: bigButton,
                    onPressed: () => Navigator.of(context).push(
                      MaterialPageRoute<void>(builder: (_) => const SendScreen()),
                    ),
                    icon: const Icon(Icons.arrow_outward_rounded),
                    label: const Text('Send'),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: FilledButton.tonalIcon(
                    key: const Key('receive'),
                    style: bigButton,
                    onPressed: () => Navigator.of(context).push(
                      MaterialPageRoute<void>(builder: (_) => const ReceiveScreen()),
                    ),
                    icon: const Icon(Icons.qr_code_2_rounded),
                    label: const Text('Receive'),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Wrap(
              alignment: WrapAlignment.center,
              children: [
                TextButton.icon(
                  key: const Key('move'),
                  onPressed: () => showMoveSheet(context),
                  icon: const Icon(Icons.swap_vert_rounded),
                  label: const Text('Move'),
                ),
                TextButton.icon(
                  key: const Key('balance-details'),
                  onPressed: openDetails,
                  icon: const Icon(Icons.info_outline_rounded),
                  label: const Text('Details'),
                ),
                if (showShared)
                  TextButton.icon(
                    key: const Key('shared-addresses'),
                    onPressed: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => const MultisigScreen())),
                    icon: const Icon(Icons.groups_outlined),
                    label: const Text('Shared'),
                  ),
              ],
            ),
            if (places.isNotEmpty) ...[
              const SizedBox(height: 8),
              Card(
                key: const Key('balance-places'),
                child: Column(
                  children: [
                    for (final p in places)
                      ListTile(
                        key: Key('place-${p.place.name}'),
                        leading: Icon(placeIcon(p.place), color: c.yec),
                        title: Text(placeName(p.place)),
                        trailing: Text('${formatYec(p.zat)} YEC', key: Key('place-${p.place.name}-amount'), style: t.bodyLarge),
                        onTap: openDetails,
                      ),
                  ],
                ),
              ),
            ],
            if (app.yedArmed) ...[
              const SizedBox(height: 12),
              BalanceCard(
                key: const Key('yed-card'),
                title: 'Yellowback',
                amount: formatYed(b.yedCents),
                unit: 'YED',
                accent: c.yed,
                subLines: [
                  if (b.yedPendingCents > 0)
                    '+ ${formatYed(b.yedPendingCents)} pending',
                  if (!app.yellowbackUsable && app.balances.syncHeight > 0) // YED widget
                    'YED hidden: this server offers no Yellowback service',
                  formatPriceLine(b.priceMicroUsd),
                ],
              ),
            ],
            if (app.miningRewards.isNotEmpty) ...[
              const SizedBox(height: 12),
              MiningRewardsCard(rewards: app.miningRewards),
            ],
            if (app.lastError != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Card(
                  color: c.danger.withValues(alpha: 0.08),
                  child: ListTile(
                    title: Text(app.lastError!, key: const Key('error')),
                    trailing: IconButton(
                      icon: const Icon(Icons.close),
                      onPressed: app.clearError,
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
