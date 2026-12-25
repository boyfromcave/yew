// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// beta4: mining rewards (coinbase outputs) shown apart, immature ones with the blocks left, the
// mature ones moved to Sapling at the exact amount, over the fake.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/api/wallet_api.dart';

import 'fake_wallet_api.dart';

void main() {
  testWidgets(
    'home: a mining reward is shown to shield first, immature with blocks left, mature moved to Sapling',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.miningRewardsAnswer = const [
        MiningReward(
          address: fakePqFalcon,
          postQuantum: true,
          outpoint: 'aa:0',
          valueZat: 1250000000,
          height: 400,
          maturesIn: 0,
        ),
        MiningReward(
          address: fakePqFalcon,
          postQuantum: true,
          outpoint: 'bb:0',
          valueZat: 625000000,
          height: 480,
          maturesIn: 21,
        ),
      ];
      await h.pump(tester);
      expect(find.byKey(const Key('mining-rewards')), findsOneWidget);
      expect(find.text('Mining reward — shield first'), findsOneWidget);
      expect(find.text('6.25000000 YEC matures in 21 blocks'), findsOneWidget);
      expect(find.text('12.50000000 YEC ready to move'), findsOneWidget);
      await tester.ensureVisible(
        find.byKey(const Key('reward-move-$fakePqFalcon')),
      );
      await tester.tap(find.byKey(const Key('reward-move-$fakePqFalcon')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('rewardMovePreview $fakePqFalcon'));
      expect(
        find.textContaining(
          'Moves exactly 12.49935000 YEC into your private balance',
        ),
        findsOneWidget,
      );
      expect(h.api.calls.where((c) => c.startsWith('pqConfirm')), isEmpty);
      await tester.tap(find.byKey(const Key('reward-move-confirm')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('pqConfirm r1'));
    },
  );

  const reward = MiningReward(
    address: fakePqFalcon,
    postQuantum: true,
    outpoint: 'aa:0',
    valueZat: 1250000000,
    height: 400,
    maturesIn: 0,
  );

  Future<Harness> refusedMove(WidgetTester tester) async {
    final h = Harness(withWallet: true);
    h.api.miningRewardsAnswer = const [reward];
    h.api.pqRebuilt = FakeWalletApi.rebuiltInfo(
      previewId: 'r1',
      from: fakePqFalcon,
      to: fakeZ,
      amountZat: 1249700000,
      firstAmountZat: 1249935000,
      feeZat: 300000,
      firstFeeZat: 65000,
      changeZat: 0,
      firstChangeZat: 0,
    );
    await h.pump(tester);
    await tester.ensureVisible(
      find.byKey(const Key('reward-move-$fakePqFalcon')),
    );
    await tester.tap(find.byKey(const Key('reward-move-$fakePqFalcon')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('reward-move-confirm')));
    await tester.pumpAndSettle();
    return h;
  }

  testWidgets(
    'home: a reward move the server refused for its shared signature asks again with the new amount and fee, then sends under the same id',
    (tester) async {
      final h = await refusedMove(tester);
      expect(h.api.calls, containsAllInOrder(['pqConfirm r1', 'pqRebuilt r1']));
      expect(
        h.api.calls.where((c) => c.startsWith('pqConfirmRebuilt')),
        isEmpty,
      );
      expect(find.byKey(const Key('reward-rebuilt-dialog')), findsOneWidget);
      expect(
        (tester.widget(find.byKey(const Key('reward-rebuilt-notice'))) as Text)
            .data,
        h.api.pqRebuilt!.notice,
      );
      expect(
        (tester.widget(find.byKey(const Key('reward-rebuilt-text'))) as Text)
            .data,
        'Moves 12.49700000 YEC (was 12.49935000 YEC) at a fee of 0.00300000 YEC (was 0.00065000 YEC).',
      );
      await tester.tap(find.byKey(const Key('reward-rebuilt-confirm')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('pqConfirmRebuilt r1 fee=300000'));
      expect(
        find.text('Moved to your private balance: ${'rr' * 32}'),
        findsOneWidget,
      );
    },
  );

  testWidgets('home: a rebuilt reward move that is cancelled moves nothing', (
    tester,
  ) async {
    final h = await refusedMove(tester);
    await tester.tap(find.byKey(const Key('reward-rebuilt-cancel')));
    await tester.pumpAndSettle();
    expect(
      h.api.calls.where((c) => c.startsWith('pqConfirmRebuilt')),
      isEmpty,
    );
    expect(find.text('Nothing was moved.'), findsOneWidget);
    expect(find.byKey(const Key('reward-rebuilt-dialog')), findsNothing);
  });

  testWidgets(
    'home: any other refusal of a reward move is shown as it is and nothing is asked again',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.miningRewardsAnswer = const [reward];
      const expiring = 'send rejected (-26): tx-expiring-soon';
      h.api.pqConfirmError = const YewError(
        kind: ErrorKind.network,
        message: expiring,
      );
      await h.pump(tester);
      await tester.ensureVisible(
        find.byKey(const Key('reward-move-$fakePqFalcon')),
      );
      await tester.tap(find.byKey(const Key('reward-move-$fakePqFalcon')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('reward-move-confirm')));
      await tester.pumpAndSettle();
      expect(find.text(expiring), findsOneWidget);
      expect(find.byKey(const Key('reward-rebuilt-dialog')), findsNothing);
      expect(h.api.calls.where((c) => c.startsWith('pqRebuilt')), isEmpty);
      expect(
        h.api.calls.where((c) => c.startsWith('pqConfirmRebuilt')),
        isEmpty,
      );
    },
  );

  testWidgets('home: no mining reward, no card', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    expect(find.byKey(const Key('mining-rewards')), findsNothing);
  });
}
