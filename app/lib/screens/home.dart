// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Home (plan §1.1, §5.1; UX plan §4): one YEC total split by address type (post-quantum first,
// then Private and Public, the "reserved for fees" sub-line only where YED is armed) with
// "Move…", the YED card below it only where YED is armed (D2), the price line, a sync
// indicator, Receive / Send. beta7: the Falcon multisig balance counts as post-quantum (in the
// total and on its own line), Bonsai on its own line once, with its signatures left; entries to Shared addresses and Bonsai keys only where
// the feature is in use or an account or key exists (never Bonsai on mainnet).
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';

import '../address_types.dart';
import '../format.dart';
import '../state/app_scope.dart';
import '../state/app_state.dart';
import '../theme.dart';
import '../widgets/balance_card.dart';
import '../widgets/claim_warning.dart';
import '../widgets/mining_rewards.dart';
import '../widgets/move_sheet.dart';
import 'keys.dart';
import 'multisig/multisig_screen.dart';
import 'receive.dart';
import 'release.dart';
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
    return Scaffold(
      appBar: AppBar(
        title: Text(
          'YEW',
          style: t.titleLarge?.copyWith(
            color: app.yedArmed ? c.yed : c.yec,
            fontWeight: FontWeight.w700,
          ),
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
              title: 'Ycash',
              amount: formatYec(app.totalYecZat + b.yecMultisigZat),
              unit: 'YEC',
              accent: c.yec,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _YecSplit(app: app, shared: _accounts.isNotEmpty, bonsaiKeys: _bonsaiKeys, mainnet: mainnet),
                  Align(
                    alignment: Alignment.centerRight,
                    child: TextButton.icon(
                      key: const Key('move'),
                      onPressed: () => showMoveSheet(context),
                      icon: const Icon(Icons.swap_vert_rounded),
                      label: const Text('Move…'),
                    ),
                  ),
                ],
              ),
            ),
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
                ],
              ),
            ],
            if (showShared || showBonsai) ...[
              const SizedBox(height: 12),
              Card(
                child: Column(
                  children: [
                    if (showShared)
                      ListTile(
                        key: const Key('shared-addresses'),
                        leading: const Icon(Icons.groups_outlined),
                        title: const Text('Shared addresses'),
                        subtitle: Text(_accounts.isEmpty ? 'k of the n key holders must sign' : '${_accounts.length} followed'),
                        onTap: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => const MultisigScreen())),
                      ),
                    if (showBonsai)
                      ListTile(
                        key: const Key('bonsai-keys'),
                        leading: const Icon(Icons.park_outlined),
                        title: const Text('Bonsai (test networks only)'),
                        subtitle: Text(_bonsaiKeys.isEmpty ? 'no Bonsai key has signed yet' : '${_bonsaiKeys.length} key${_bonsaiKeys.length == 1 ? '' : 's'} · signatures left'),
                        onTap: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => const BonsaiKeysScreen())),
                      ),
                  ],
                ),
              ),
            ],
            if (app.miningRewards.isNotEmpty) ...[
              const SizedBox(height: 12),
              MiningRewardsCard(rewards: app.miningRewards),
            ],
            const SizedBox(height: 12),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 4),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      formatPriceLine(b.priceMicroUsd),
                      key: const Key('price'),
                      style: t.bodyMedium,
                    ),
                  ),
                  // Flexible + ellipsis: a sync message beside the price line overflowed a
                  // phone-width row (402 pt iPhone: 138 px) while the 800x600 widget tests passed.
                  Flexible(
                    child: Text(
                      app.syncing
                          ? '${app.syncMessage} · ${app.syncPercent}%'
                          : app.behindNote.isNotEmpty
                          ? 'server is behind'
                          : (b.syncHeight > 0
                                ? 'synced to ${b.syncHeight}'
                                : 'not synced'),
                      key: const Key('sync-state'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      textAlign: TextAlign.end,
                      style: t.bodySmall?.copyWith(color: c.pending),
                    ),
                  ),
                ],
              ),
            ),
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
            const SizedBox(height: 24),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    key: const Key('receive'),
                    onPressed: () => Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => const ReceiveScreen(),
                      ),
                    ),
                    icon: const Icon(Icons.qr_code_2_rounded),
                    label: const Text('Receive'),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: FilledButton.icon(
                    key: const Key('send'),
                    onPressed: () => Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => const SendScreen(),
                      ),
                    ),
                    icon: const Icon(Icons.arrow_outward_rounded),
                    label: const Text('Send'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// The two lines under the YEC total: Private (shielded) and Public (transparent). Plain words
/// for a non-expert; YED and fees always use the public part (yew-shielded plan §4).
class _YecSplit extends StatelessWidget {
  const _YecSplit({required this.app, required this.shared, required this.bonsaiKeys, required this.mainnet});
  final AppState app;
  /// The wallet follows a shared address: its line shows also at 0.
  final bool shared;
  /// The wallet's Bonsai keys (their signatures left).
  final List<BonsaiKeyInfo> bonsaiKeys;
  final bool mainnet;

  @override
  Widget build(BuildContext context) {
    final b = app.balances;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final small = t.bodySmall?.copyWith(color: c.pending);
    Widget line(Key key, IconData icon, String label, int zat) => Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Row(
        children: [
          Icon(icon, size: 16, color: c.yec),
          const SizedBox(width: 6),
          Flexible(child: Text(label, style: t.bodyMedium, overflow: TextOverflow.ellipsis)),
          const Spacer(),
          Text('${formatYec(zat)} YEC', key: key, style: t.bodyMedium),
        ],
      ),
    );
    Widget note(String s, [Key? key]) => Padding(
      padding: const EdgeInsets.only(left: 22, top: 2),
      child: Text(s, key: key, style: small),
    );
    final String? privateNote = b.shieldedSendable
        ? null
        : app.syncing
        ? 'Syncing private balance… sending available at 100%'
        : (app.shieldedNote.isNotEmpty
              ? app.shieldedNote
              : 'Private balance not up to date: sync to send from it');
    final f = app.features;
    final bonsaiLeft = bonsaiKeys.isEmpty ? null : bonsaiKeys.map((k) => k.signaturesLeft).reduce((x, y) => x < y ? x : y);
    final showBonsai = b.yecPqBonsaiZat > 0 || (!mainnet && f?.bonsai.state == FeatureState.active);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // UX plan §4: post-quantum first (Falcon, SLH-DSA, Bonsai, Shared), then Private, then
        // Public, each where it holds YEC or is active on this network
        if (app.falconActive || b.yecPqFalconZat > 0)
          line(const Key('yec-pq-falcon'), Icons.shield_outlined, 'Falcon', b.yecPqFalconZat),
        if (f?.slhDsa.state == FeatureState.active || b.yecPqSlhZat > 0)
          line(const Key('yec-pq-slh'), Icons.shield_outlined, 'SLH-DSA', b.yecPqSlhZat),
        if (showBonsai) ...[
          line(const Key('yec-pq-bonsai'), Icons.park_outlined, 'Bonsai (test networks only)', b.yecPqBonsaiZat),
          if (bonsaiLeft != null) note('${groupThousands(bonsaiLeft)} of ${groupThousands(bonsaiKeys.first.signatureLimit)} signatures left', const Key('bonsai-left')),
        ],
        if (shared || b.yecMultisigZat > 0)
          line(
            const Key('yec-pq-multisig'),
            Icons.groups_outlined,
            'Shared address',
            b.yecMultisigZat,
          ),
        line(
          const Key('yec-private'),
          Icons.lock_rounded,
          'Private',
          b.yecShieldedZat,
        ),
        if (app.noDepositActive) note('Receives from private (Sapling) addresses only', const Key('private-no-deposit')),
        if (privateNote != null) note(privateNote, const Key('private-note')),
        if (b.yecShieldedPendingZat > 0)
          note('${formatYec(b.yecShieldedPendingZat)} YEC pending'),
        line(
          const Key('yec-public'),
          Icons.public_rounded,
          'Public (ECC)',
          app.publicYecZat,
        ),
        if (app.yedArmed) note('${formatYec(b.yecReservedZat)} YEC reserved for fees'),
        if (b.yecPendingZat > 0)
          note('${formatYec(b.yecPendingZat)} YEC pending'),
        if (app.pqUnindexed) note(app.api.pqUnindexedNote(), const Key('pq-unindexed')),
        if (app.behindNote.isNotEmpty) note(app.behindNote, const Key('server-behind')),
        if (app.historyNote.isNotEmpty) note(app.historyNote, const Key('history-unchecked')),
        if (b.yecPqZat > 0 && b.pqCoins.isNotEmpty)
          InkWell(
            key: const Key('pq-yec'),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => ReleaseScreen.pqCoin(coin: b.pqCoins.first)),
            ),
            child: note(
              '${formatYec(b.yecPqZat)} YEC at your post-quantum addresses · tap to move it to your wallet',
            ),
          ),
        // never in a spendable total: YEC staged for a mint in progress is listed on its own
        // (build::mint::staged_for_mint_zat, as the web wallet shows it)
        if (b.yecStagedForMintZat > 0)
          note(
            '${formatYec(b.yecStagedForMintZat)} YEC staged for a mint in progress (not spendable until the mint finishes or lapses)',
            const Key('yec-staged-for-mint'),
          ),
        if (b.heldCount > 0)
          note(
            '${b.heldCount} output${b.heldCount == 1 ? '' : 's'} held: not spent as YEC until ${b.heldCount == 1 ? 'it is' : 'they are'} shown to carry no YED',
          ),
      ],
    );
  }
}
