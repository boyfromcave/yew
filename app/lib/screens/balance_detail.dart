// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Balance details, one tap from Home: the YEC by address type with the scheme names, the notes
// Home leaves out (pending, the YED fee reserve where YED is armed, no-deposit, held or staged
// coins), a short Bonsai warning only under half of its signatures left, and the Bonsai keys.
import 'package:flutter/material.dart';

import '../address_types.dart';
import '../api/wallet_api.dart';
import '../format.dart';
import '../state/app_scope.dart';
import '../theme.dart';
import '../widgets/balance_places.dart';
import 'keys.dart';
import 'release.dart';

class BalanceDetailScreen extends StatelessWidget {
  const BalanceDetailScreen({super.key, required this.shared, required this.bonsaiKeys, required this.showBonsaiKeys});

  /// The wallet follows a shared address: its line shows also at 0.
  final bool shared;

  /// The wallet's Bonsai keys (their signatures left).
  final List<BonsaiKeyInfo> bonsaiKeys;

  /// The Bonsai keys entry (a test network where Bonsai is in use).
  final bool showBonsaiKeys;

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final b = app.balances;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final small = t.bodySmall?.copyWith(color: c.pending);
    final mainnet = app.settings.network == NetworkId.mainnet;
    final f = app.features;
    Widget line(Key key, IconData icon, String label, int zat) => Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Row(
        children: [
          Icon(icon, size: 18, color: c.yec),
          const SizedBox(width: 8),
          Flexible(child: Text(label, style: t.bodyLarge, overflow: TextOverflow.ellipsis)),
          const Spacer(),
          Text('${formatYec(zat)} YEC', key: key, style: t.bodyLarge),
        ],
      ),
    );
    Widget note(String s, [Key? key, Color? color]) => Padding(
      padding: const EdgeInsets.only(left: 26, top: 2),
      child: Text(s, key: key, style: color == null ? small : small?.copyWith(color: color)),
    );
    final String? privateNote = b.shieldedSendable
        ? null
        : app.syncing
        ? 'Syncing private balance… sending available at 100%'
        : (app.shieldedNote.isNotEmpty ? app.shieldedNote : 'Private balance not up to date: sync to send from it');
    final low = bonsaiLow(bonsaiKeys);
    final showBonsai = b.yecPqBonsaiZat > 0 || (!mainnet && f?.bonsai.state == FeatureState.active);
    return Scaffold(
      appBar: AppBar(title: const Text('Balance details')),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(20, 4, 20, 24),
        children: [
          // post-quantum first (Falcon, SLH-DSA, Bonsai, Shared), then Private, then the older
          // (ECC) address, each where it holds YEC or is active on this network
          if (app.falconActive || b.yecPqFalconZat > 0)
            line(const Key('yec-pq-falcon'), placeIcon(BalancePlace.quantumSafe), 'Falcon', b.yecPqFalconZat),
          if (f?.slhDsa.state == FeatureState.active || b.yecPqSlhZat > 0)
            line(const Key('yec-pq-slh'), placeIcon(BalancePlace.quantumSafe), 'SLH-DSA', b.yecPqSlhZat),
          if (showBonsai) ...[
            line(const Key('yec-pq-bonsai'), Icons.park_outlined, 'Bonsai (test networks only)', b.yecPqBonsaiZat),
            if (low != null)
              note('Few signatures left (${groupThousands(low.$1)}). Move these coins to a new address.', const Key('bonsai-low'), c.danger),
          ],
          if (shared || b.yecMultisigZat > 0)
            line(const Key('yec-pq-multisig'), placeIcon(BalancePlace.shared), 'Shared address', b.yecMultisigZat),
          if (b.yecPqZat > 0 && b.pqCoins.isNotEmpty)
            InkWell(
              key: const Key('pq-yec'),
              onTap: () => Navigator.of(context).push(
                MaterialPageRoute<void>(builder: (_) => ReleaseScreen.pqCoin(coin: b.pqCoins.first)),
              ),
              child: note('Tap to move ${formatYec(b.yecPqZat)} YEC from your quantum-safe addresses to your wallet'),
            ),
          line(const Key('yec-private'), placeIcon(BalancePlace.private), 'Private (Sapling)', b.yecShieldedZat),
          if (app.noDepositActive) note('Receives from private (Sapling) addresses only', const Key('private-no-deposit')),
          if (privateNote != null) note(privateNote, const Key('private-note')),
          if (b.yecShieldedPendingZat > 0) note('${formatYec(b.yecShieldedPendingZat)} YEC pending'),
          line(const Key('yec-public'), placeIcon(BalancePlace.older), 'Older address (ECC)', app.publicYecZat),
          if (app.yedArmed) note('${formatYec(b.yecReservedZat)} YEC reserved for fees'),
          if (b.yecPendingZat > 0) note('${formatYec(b.yecPendingZat)} YEC pending'),
          // never in a spendable total: YEC staged for a mint in progress is listed on its own
          if (b.yecStagedForMintZat > 0)
            note(
              '${formatYec(b.yecStagedForMintZat)} YEC staged for a mint in progress (not spendable until the mint finishes or lapses)',
              const Key('yec-staged-for-mint'),
            ),
          if (b.heldCount > 0)
            note(
              app.yedArmed
                  ? '${b.heldCount} output${b.heldCount == 1 ? '' : 's'} held: not spent as YEC until ${b.heldCount == 1 ? 'it is' : 'they are'} shown to carry no YED'
                  : '${b.heldCount} output${b.heldCount == 1 ? '' : 's'} held, not spendable yet',
              const Key('yec-held'),
            ),
          const SizedBox(height: 16),
          Text(b.syncHeight > 0 ? 'Synced to block ${b.syncHeight}' : 'Not synced yet', key: const Key('detail-sync-height'), style: small),
          if (showBonsaiKeys) ...[
            const SizedBox(height: 8),
            ListTile(
              key: const Key('bonsai-keys'),
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.park_outlined),
              title: const Text('Bonsai keys'),
              trailing: const Icon(Icons.chevron_right_rounded),
              onTap: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => const BonsaiKeysScreen())),
            ),
          ],
        ],
      ),
    );
  }
}
