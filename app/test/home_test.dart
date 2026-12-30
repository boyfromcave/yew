// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/format.dart';
import 'package:yew_app/widgets/balance_places.dart';

import 'fake_wallet_api.dart';

Future<void> openDetails(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('balance-details')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('home renders balances, reserve, pending and the price line from the bridge', (tester) async {
    final h = Harness(withWallet: true);
    h.api.balancesAnswer = const Balances(
      yecZat: 123456789,
      yecReservedZat: 105000,
      yecPendingZat: 50000,
      yedCents: 1234567,
      yedPendingCents: 250,
      priceMicroUsd: 520000,
      heldCount: 1,
      syncHeight: 484,
      yedSendMinZat: 21000, yecShieldedZat: 0, yecShieldedSpendableZat: 0, yecShieldedPendingZat: 0, shieldedScannedHeight: 0, shieldedSendable: false,
      yecPqZat: 0,
      yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
    );
    await h.pump(tester);
    // nothing staged for a mint: no row
    expect(find.byKey(const Key('yec-staged-for-mint')), findsNothing);
    // a server that indexes post-quantum addresses: no "not looked up" line
    expect(find.byKey(const Key('pq-unindexed')), findsNothing);
    // The lock screen auto-unlocks (no biometrics) and Home syncs once.
    expect(h.api.calls, contains('unlock'));
    expect(h.api.calls, contains('sync'));
    expect(find.text('\$12,345.67'.replaceAll(',', '')), findsOneWidget);
    expect(find.text('+ \$2.50 pending'), findsOneWidget);
    // One YEC total (private + public, the reserve included), the pending part, one place.
    expect(find.text('1.23561789'), findsOneWidget);
    expect(find.text('+ 0.00050000 YEC on the way'), findsOneWidget);
    expect((tester.widget(find.byKey(const Key('place-older-amount'))) as Text).data, '1.23561789 YEC');
    expect(find.text('Older address'), findsOneWidget);
    expect(find.text('1 YED = \$1.00 · mint price 1.92 YEC'), findsOneWidget);
    expect(find.text('Up to date'), findsOneWidget);
    // no technical captions on Home
    expect(find.text('SLH-DSA'), findsNothing);
    expect(find.textContaining('reserved for fees'), findsNothing);
    expect(find.textContaining('held'), findsNothing);
    // the details: the schemes named (zero here), the reserve, pending, held
    await openDetails(tester);
    expect((tester.widget(find.byKey(const Key('yec-private'))) as Text).data, '0.00000000 YEC');
    expect(find.text('SLH-DSA'), findsOneWidget);
    expect(find.text('Falcon'), findsOneWidget);
    expect((tester.widget(find.byKey(const Key('yec-public'))) as Text).data, '1.23561789 YEC');
    expect(find.text('0.00105000 YEC reserved for fees'), findsOneWidget);
    expect(find.text('0.00050000 YEC pending'), findsOneWidget);
    expect(find.textContaining('1 output held'), findsOneWidget);
    expect(find.text('Synced to block 484'), findsOneWidget);
  });

  testWidgets('YEC staged for a mint shows on its own row, never in the spendable total', (tester) async {
    final h = Harness(withWallet: true);
    h.api.balancesAnswer = const Balances(
      yecZat: 100000,
      yecReservedZat: 0,
      yecPendingZat: 0,
      yedCents: 0,
      yedPendingCents: 0,
      heldCount: 0,
      syncHeight: 484,
      yedSendMinZat: 21000, yecShieldedZat: 0, yecShieldedSpendableZat: 0, yecShieldedPendingZat: 0, shieldedScannedHeight: 0, shieldedSendable: false,
      yecPqZat: 0,
      yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 250000000, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
    );
    await h.pump(tester);
    // the total is the public coins alone
    expect(find.text('0.00100000'), findsOneWidget);
    expect(find.textContaining('2.50100000'), findsNothing);
    await openDetails(tester);
    expect(
      (tester.widget(find.byKey(const Key('yec-staged-for-mint'))) as Text).data,
      '2.50000000 YEC staged for a mint in progress (not spendable until the mint finishes or lapses)',
    );
    expect(find.text('0.00100000 YEC'), findsOneWidget);
  });

  testWidgets('a server that cannot look up post-quantum addresses is said, never a silent 0', (tester) async {
    final h = Harness(withWallet: true);
    h.api.pqUnindexed = true;
    await h.pump(tester);
    expect(
      (tester.widget(find.byKey(const Key('pq-unindexed'))) as Text).data,
      'post-quantum addresses not looked up',
    );
  });

  testWidgets('a history still to be read once more is said', (tester) async {
    final h = Harness(withWallet: true);
    h.api.historyNote = 'The history is being checked once more';
    await h.pump(tester);
    expect(
      (tester.widget(find.byKey(const Key('history-unchecked'))) as Text).data,
      'The history is being checked once more',
    );
  });

  testWidgets('a server that is behind is said on Home and Send', (tester) async {
    final h = Harness(withWallet: true);
    h.api.behindNote = 'balance known up to block 80 of 484';
    await h.pump(tester);
    expect((tester.widget(find.byKey(const Key('server-behind'))) as Text).data, h.api.behindNote);
    expect(find.text('Up to date'), findsNothing);
    expect(find.text('Server is behind'), findsOneWidget);
    await tester.tap(find.byKey(const Key('send')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('asset-toggle')), findsOneWidget);
    expect((tester.widget(find.byKey(const Key('server-behind')).last) as Text).data, h.api.behindNote);
  });

  testWidgets('YEC at an own post-quantum address shows apart from the balance and moves to the wallet', (tester) async {
    final h = Harness(withWallet: true);
    final coin = '${'c0' * 32}:0';
    h.api.balancesAnswer = Balances(
      yecZat: 100000,
      yecReservedZat: 0,
      yecPendingZat: 0,
      yedCents: 0,
      yedPendingCents: 0,
      heldCount: 0,
      syncHeight: 484,
      yedSendMinZat: 21000, yecShieldedZat: 0, yecShieldedSpendableZat: 0, yecShieldedPendingZat: 0, shieldedScannedHeight: 0, shieldedSendable: false,
      yecPqZat: 150000000,
      yecPqSlhZat: 150000000, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [coin],
    );
    await h.pump(tester);
    // Home: Quantum-safe and Older address, and the total counts both
    expect((tester.widget(find.byKey(const Key('place-quantumSafe-amount'))) as Text).data, '1.50000000 YEC');
    expect((tester.widget(find.byKey(const Key('place-older-amount'))) as Text).data, '0.00100000 YEC');
    expect(find.text('1.50100000'), findsOneWidget);
    await tester.tap(find.byKey(const Key('place-quantumSafe')));
    await tester.pumpAndSettle();
    // Not in the public balance: no P2PKH path spends it.
    expect((tester.widget(find.byKey(const Key('yec-public'))) as Text).data, '0.00100000 YEC');
    // beta2 D-8: its scheme's row
    expect((tester.widget(find.byKey(const Key('yec-pq-slh'))) as Text).data, '1.50000000 YEC');
    expect((tester.widget(find.byKey(const Key('yec-pq-falcon'))) as Text).data, '0.00000000 YEC');
    expect(find.text('Tap to move 1.50000000 YEC from your quantum-safe addresses to your wallet'), findsOneWidget);
    await tester.tap(find.byKey(const Key('pq-yec')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('releasePreview $coin'));
    expect(find.text('Move to wallet'), findsOneWidget);
    expect(find.text('1.49997000 YEC'), findsOneWidget);
    expect(find.text('0.00003000 YEC (out of the coin, priced by size)'), findsOneWidget);
    expect(find.text('Coin'), findsOneWidget);
    await tester.longPress(find.byKey(const Key('slide-to-confirm')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('releaseConfirm rl-$coin'));
  });

  Balances split({int public = 0, int private = 0, int falcon = 0, int slh = 0, int bonsai = 0, int shared = 0, int yedCents = 0}) => Balances(
    yecZat: public, yecReservedZat: 0, yecPendingZat: 0, yedCents: yedCents, yedPendingCents: 0, priceMicroUsd: 520000, heldCount: 0,
    syncHeight: 484, yedSendMinZat: 21000, yecShieldedZat: private, yecShieldedSpendableZat: private, yecShieldedPendingZat: 0,
    shieldedScannedHeight: 484, shieldedSendable: true, yecPqZat: falcon + slh + bonsai, yecPqSlhZat: slh, yecPqFalconZat: falcon,
    yecStagedForMintZat: 0, yecPqBonsaiZat: bonsai, yecMultisigZat: shared, yecPqTotalZat: falcon + slh + bonsai + shared, pqCoins: const [],
  );
  final regtest = networkFeaturesOf(pq: feature('pqaddresses', FeatureState.active, 1), bonsai: feature('bonsai', FeatureState.active, 1));
  const bonsaiAddr = 'rqbBonsai8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6yb';

  testWidgets('Home simple: a place at 0 has no row', (tester) async {
    final h = Harness(withWallet: true);
    h.api.networkFeaturesAnswer = regtest;
    h.api.balancesAnswer = split(private: 200000000);
    await h.pump(tester);
    expect((tester.widget(find.byKey(const Key('place-private-amount'))) as Text).data, '2.00000000 YEC');
    for (final p in ['quantumSafe', 'shared', 'older']) {
      expect(find.byKey(Key('place-$p')), findsNothing, reason: p);
    }
    // nothing anywhere: no list at all
    h.api.balancesAnswer = split();
    await h.state.sync();
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('balance-places')), findsNothing);
  });

  test('bonsaiLow: under half of the limit only, the fewest left of all keys', () {
    BonsaiKeyInfo k(int left) => BonsaiKeyInfo(index: 0, address: bonsaiAddr, signaturesUsed: 1000 - left, signaturesLeft: left, signatureLimit: 1000);
    expect(bonsaiLow([k(500)]), isNull);
    expect(bonsaiLow([k(499)]), (499, 1000));
    expect(bonsaiLow([k(900), k(10), k(400)]), (10, 1000));
    expect(bonsaiLow(const []), isNull);
  });

  testWidgets('Home simple: Falcon, SLH-DSA and Bonsai are one Quantum-safe row; the details name them', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = regtest;
    h.api.balancesAnswer = split(public: 100, falcon: 100000000, slh: 50000000, bonsai: 25000000);
    await h.pump(tester);
    expect(find.byKey(const Key('place-quantumSafe')), findsOneWidget);
    expect((tester.widget(find.byKey(const Key('place-quantumSafe-amount'))) as Text).data, '1.75000000 YEC');
    expect(find.text('Quantum-safe'), findsOneWidget);
    for (final name in ['Falcon', 'SLH-DSA', 'Bonsai (test networks only)']) {
      expect(find.text(name), findsNothing, reason: name);
    }
    expect(find.textContaining('signatures'), findsNothing);
    await tester.tap(find.byKey(const Key('place-quantumSafe')));
    await tester.pumpAndSettle();
    expect((tester.widget(find.byKey(const Key('yec-pq-falcon'))) as Text).data, '1.00000000 YEC');
    expect((tester.widget(find.byKey(const Key('yec-pq-slh'))) as Text).data, '0.50000000 YEC');
    expect((tester.widget(find.byKey(const Key('yec-pq-bonsai'))) as Text).data, '0.25000000 YEC');
  });

  testWidgets('Home simple: nothing about YED while YED is not armed, on Home or in the details', (tester) async {
    final h = Harness(withWallet: true);
    h.api.networkFeaturesAnswer = regtest;
    h.api.balancesAnswer = split(public: 150000000, yedCents: 5000);
    await h.pump(tester);
    expect(find.byKey(const Key('yed-card')), findsNothing);
    expect(find.textContaining('YED'), findsNothing);
    expect(find.textContaining('Yellowback'), findsNothing);
    await tester.tap(find.byKey(const Key('balance-details')));
    await tester.pumpAndSettle();
    expect(find.textContaining('YED'), findsNothing);
    expect(find.textContaining('reserved for fees'), findsNothing);
  });

  Future<void> bonsaiDetails(WidgetTester tester, int left) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = regtest;
    h.api.balancesAnswer = split(bonsai: 4000);
    h.api.bonsaiKeysAnswer = [BonsaiKeyInfo(index: 0, address: bonsaiAddr, signaturesUsed: 1000 - left, signaturesLeft: left, signatureLimit: 1000)];
    await h.pump(tester);
    await tester.pumpAndSettle();
    expect(find.textContaining('signatures left ('), findsNothing); // never a count on Home
    expect(find.byKey(const Key('bonsai-low-home')), left * 2 < 1000 ? findsOneWidget : findsNothing, reason: '$left of 1000');
    await tester.tap(find.byKey(const Key('place-quantumSafe')));
    await tester.pumpAndSettle();
    expect(find.textContaining('of 1,000'), findsNothing); // no count of the budget
  }

  testWidgets('Home simple: no Bonsai warning at 50 % of its signatures left (500 of 1000)', (tester) async {
    await bonsaiDetails(tester, 500);
    expect(find.byKey(const Key('yec-pq-bonsai')), findsOneWidget);
    expect(find.byKey(const Key('bonsai-low')), findsNothing);
  });

  testWidgets('Home simple: a short Bonsai warning on Home and in the details under 50 % left (499 of 1000)', (tester) async {
    await bonsaiDetails(tester, 499);
    expect((tester.widget(find.byKey(const Key('bonsai-low'))) as Text).data, 'Few signatures left (499). Move these coins to a new address.');
    Navigator.of(tester.element(find.byKey(const Key('bonsai-low')))).pop();
    await tester.pumpAndSettle();
    expect((tester.widget(find.byKey(const Key('bonsai-low-home'))) as Text).data, 'Bonsai: few signatures left. See details.');
  });

  testWidgets('history tab lists verdict labels from the bridge', (tester) async {
    final h = Harness(withWallet: true);
    h.api.historyAnswer = [
      HistoryItem(txid: 'ab' * 32, height: 0, pending: true, yecDeltaZat: -1000, yedDeltaCents: -1234, label: 'sending \$12.34', verdict: '', kind: 'transfer', hasPayload: true, shielded: false, memo: ''),
      HistoryItem(txid: 'cd' * 32, height: 470, pending: false, yecDeltaZat: 100000000, yedDeltaCents: 5000, label: 'received \$50.00', verdict: 'ok', kind: 'transfer', hasPayload: true, shielded: false, memo: ''),
      HistoryItem(txid: 'ef' * 32, height: 460, pending: false, yecDeltaZat: 50000000, yedDeltaCents: 0, label: 'received YEC', verdict: '', kind: '', hasPayload: false, shielded: false, memo: ''),
    ];
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('tab-history')));
    await tester.pumpAndSettle();
    expect(find.text('sending \$12.34'), findsOneWidget);
    expect(find.text('received \$50.00'), findsOneWidget);
    expect(find.text('height 470 · ok'), findsOneWidget);
    expect(find.text('+\$50.00'), findsOneWidget);
    expect(find.text('+0.50000000 YEC'), findsOneWidget);
    await tester.tap(find.text('received \$50.00'));
    await tester.pumpAndSettle();
    expect(find.text('cd' * 32), findsOneWidget);
    expect(find.text('confirmed at height 470'), findsOneWidget);
  });

  test('amount rules', () {
    expect(formatYed(0), '\$0.00');
    expect(formatYed(1234567), '\$12345.67');
    expect(formatYed(-5), '-\$0.05');
    expect(formatYec(21000), '0.00021000');
    expect(formatYec(150000000), '1.50000000');
    expect(parseYedCents('12.3'), 1230);
    expect(parseYedCents('\$0.99'), 99);
    expect(parseYedCents('1.234'), isNull);
    expect(parseYecZat('0.5'), 50000000);
    expect(parseYecZat('1.000000001'), isNull);
    expect(formatPriceLine(null), '1 YED = \$1.00 · mint price unavailable');
    expect(formatPriceLine(2000000), '1 YED = \$1.00 · mint price 0.5000 YEC');
  });
}
