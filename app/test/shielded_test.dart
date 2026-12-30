// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// yew-shielded plan S3: the private (Sapling) states of the existing screens, over the fake.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/state/secrets.dart';
import 'package:yew_app/widgets/preview_card.dart';

import 'fake_wallet_api.dart';

const synced = Balances(
  yecZat: 150000000,
  yecReservedZat: 105000,
  yecPendingZat: 0,
  yedCents: 5000,
  yedPendingCents: 0,
  priceMicroUsd: 520000,
  heldCount: 0,
  syncHeight: 484,
  yedSendMinZat: 21000,
  yecShieldedZat: 50000000,
  yecShieldedSpendableZat: 40000000,
  yecShieldedPendingZat: 10000000,
  shieldedScannedHeight: 484,
  shieldedSendable: true,
  yecPqZat: 0,
  yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
);

SyncEvent ev(
  SyncStage stage,
  int percent, {
  String shieldedMessage = '',
  bool sendable = false,
}) => SyncEvent(
  stage: stage,
  message: stage == SyncStage.done
      ? 'Synced to 484'
      : 'Scanning private balance',
  tip: 484,
  syncHeight: 484,
  yellowbackUsable: true,
  percent: percent,
  shieldedHeight: 300,
  shieldedSendable: sendable,
  shieldedMessage: shieldedMessage,
  pqUnindexed: false,
  historyNote: '',
  behindNote: '',
);

Future<void> openSendYec(WidgetTester tester, Harness h) async {
  await h.pump(tester);
  await tester.tap(find.byKey(const Key('send')));
  await tester.pumpAndSettle();
  await tester.tap(find.text('YEC'));
  await tester.pumpAndSettle();
}

Future<void> previewTo(
  WidgetTester tester,
  String to, {
  String amount = '0.5',
  String? memo,
}) async {
  await tester.enterText(find.byKey(const Key('address')), to);
  await tester.enterText(find.byKey(const Key('amount')), amount);
  await tester.pump();
  if (memo != null) await tester.enterText(find.byKey(const Key('memo')), memo);
  await tester.tap(find.byKey(const Key('preview')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'home: one YEC total split into Private and Public; YED card unchanged',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = synced;
      await h.pump(tester);
      expect(
        find.text('2.00105000'),
        findsOneWidget,
      ); // 0.5 private + 1.5 + 0.00105 public
      expect(find.text('Private'), findsOneWidget);
      expect(find.text('Older address'), findsOneWidget);
      expect(find.text('+ 0.10000000 YEC on the way'), findsOneWidget);
      expect(find.text('\$50.00'), findsOneWidget);
      await tester.tap(find.byKey(const Key('balance-details')));
      await tester.pumpAndSettle();
      expect(find.text('Private (Sapling)'), findsOneWidget);
      expect(find.text('Older address (ECC)'), findsOneWidget);
      expect(
        tester.widget<Text>(find.byKey(const Key('yec-private'))).data,
        '0.50000000 YEC',
      );
      expect(
        tester.widget<Text>(find.byKey(const Key('yec-public'))).data,
        '1.50105000 YEC',
      );
      expect(
        find.text('0.10000000 YEC pending'),
        findsOneWidget,
      ); // private, on its way
      expect(find.text('0.00105000 YEC reserved for fees'), findsOneWidget);
      expect(
        find.byKey(const Key('private-note')),
        findsNothing,
      ); // sendable: no note
    },
  );

  testWidgets(
    'home: while the private scan runs, "sending available at 100%"; after, why it stopped',
    (tester) async {
      final h = Harness(withWallet: true);
      final ctl = StreamController<SyncEvent>();
      h.api.syncController = ctl;
      // Not Harness.pump: the sync spinner never settles while the stream is open.
      tester.view.physicalSize = const Size(1080, 2400);
      tester.view.devicePixelRatio = 2.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      await tester.pumpWidget(h.app);
      for (var i = 0; i < 5; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      ctl.add(ev(SyncStage.shieldedScanning, 42));
      await tester.pump();
      await tester.tap(find.byKey(const Key('balance-details')));
      for (var i = 0; i < 5; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(
        find.text('Syncing private balance… sending available at 100%'),
        findsOneWidget,
      );
      expect(find.text('Scanning private balance · 42%'), findsOneWidget);
      ctl.add(
        ev(
          SyncStage.done,
          100,
          shieldedMessage: 'private sync skipped: the server is unreachable',
        ),
      );
      await ctl.close();
      await tester.pumpAndSettle();
      expect(
        find.text('private sync skipped: the server is unreachable'),
        findsOneWidget,
      );
      expect(find.textContaining('Syncing private balance'), findsNothing);
    },
  );

  testWidgets(
    'home on a phone-width screen: a long sync line fits; a failed sync stays on screen after the refresh',
    (tester) async {
      final h = Harness(withWallet: true);
      final ctl = StreamController<SyncEvent>();
      h.api.syncController = ctl;
      // An iPhone 17 Pro (402 x 874 pt): the device run found the sync line overflowing the price row.
      tester.view.physicalSize = const Size(1206, 2622);
      tester.view.devicePixelRatio = 3.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      await tester.pumpWidget(h.app);
      for (var i = 0; i < 5; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      ctl.add(ev(SyncStage.shieldedScanning, 42));
      await tester.pump();
      expect(tester.takeException(), isNull);
      const refused =
          'rpc Some resource has been exhausted: rate limited: at most 20 calls per burst, one more per 1s';
      ctl.add(
        const SyncEvent(
          stage: SyncStage.failed,
          message: refused,
          tip: 0,
          syncHeight: 0,
          yellowbackUsable: false,
          percent: 0,
          shieldedHeight: 0,
          shieldedSendable: false,
          shieldedMessage: '',
          pqUnindexed: false,
          historyNote: '',
          behindNote: '',
        ),
      );
      await ctl.close();
      await tester.pumpAndSettle();
      expect(
        find.text(refused),
        findsOneWidget,
        reason: 'refresh() must not clear the failed sync',
      );
    },
  );

  testWidgets(
    'receive: the private address when chosen; the Legacy and YED rows; new private address',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = synced;
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('receive')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('receive-row-shielded')));
      await tester.tap(find.byKey(const Key('receive-row-shielded')));
      await tester.pumpAndSettle();
      expect(find.text(fakeZ), findsOneWidget);
      expect(find.textContaining('hidden on the chain'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('new-address')));
      await tester.tap(find.byKey(const Key('new-address')));
      await tester.pumpAndSettle();
      expect(find.text('New private address'), findsOneWidget);
      expect(h.api.freshPrivate, 1);
      expect(h.api.fresh, 0);
      expect(find.text(fakeZ2), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('receive-row-transparent')));
      await tester.tap(find.byKey(const Key('receive-row-transparent')));
      await tester.pumpAndSettle();
      expect(find.text(fakeS), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('receive-row-yed')));
      await tester.tap(find.byKey(const Key('receive-row-yed')));
      await tester.pumpAndSettle();
      expect(find.text(fakeYe), findsOneWidget);
      expect(find.text('New address'), findsOneWidget);
    },
  );

  testWidgets(
    'send: the message field appears only for a private address, counts bytes, caps at 512',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = synced;
      h.api.yecFunding = YecFunding.shielded;
      await openSendYec(tester, h);
      expect(
        find.text('0.40000000 YEC private · 1.50000000 YEC public'),
        findsOneWidget,
      );
      await tester.enterText(find.byKey(const Key('address')), 'smRecipient');
      await tester.pump();
      expect(find.byKey(const Key('memo')), findsNothing);
      expect(find.byKey(const Key('everything')), findsOneWidget);
      await tester.enterText(find.byKey(const Key('address')), fakeZ);
      await tester.pump();
      expect(find.byKey(const Key('memo')), findsOneWidget);
      expect(find.byKey(const Key('everything')), findsNothing);
      // 300 two-byte characters: 600 bytes, over the limit although under 512 characters.
      await tester.enterText(find.byKey(const Key('memo')), 'é' * 300);
      await tester.pump();
      expect(find.text('600 / 512 bytes'), findsOneWidget);
      expect(find.text('Too long: at most 512 bytes'), findsOneWidget);
      expect(
        tester.widget<FilledButton>(find.byKey(const Key('preview'))).onPressed,
        isNull,
      );
      await tester.enterText(find.byKey(const Key('memo')), 'thanks for lunch');
      await tester.enterText(find.byKey(const Key('amount')), '0.25');
      await tester.pump();
      expect(find.text('16 / 512 bytes'), findsOneWidget);
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      // The send preview parses the ys1… recipient in the core (validate_address kind sapling).
      expect(
        h.api.calls,
        contains('yecPreview $fakeZ 25000000 false memo=thanks for lunch'),
      );
      expect(find.text('your private balance'), findsOneWidget);
      expect(
        find.widgetWithText(PreviewRow, 'thanks for lunch'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('reveals')), findsNothing);
      await tester.longPress(find.byKey(const Key('slide-to-confirm')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('yecConfirm p1'));
    },
  );

  testWidgets('send: YED to a private address is refused before the core', (
    tester,
  ) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('send')));
    await tester.pumpAndSettle();
    await previewTo(tester, fakeZ, amount: '1');
    expect(
      find.text('YED can only be sent to a public address (yb… or s…).'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('memo')), findsNothing);
    expect(h.api.calls.where((c) => c.startsWith('yedPreview')), isEmpty);
  });

  testWidgets(
    'send: the amber line when a payment leaves the private balance',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = synced;
      h.api.yecFunding = YecFunding.shielded;
      h.api.revealsShielded = true;
      await openSendYec(tester, h);
      await previewTo(tester, 'smRecipient');
      expect(h.api.calls, contains('yecPreview smRecipient 50000000 false'));
      expect(
        find.text('This payment leaves your private balance'),
        findsOneWidget,
      );
      expect(find.text('your private balance'), findsOneWidget);
    },
  );

  testWidgets(
    'send: first private send with no address set downloads from the standard source, then sends',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = synced;
      h.api.yecFunding = YecFunding.shielded;
      h.api.paramsNeeded = true;
      await openSendYec(tester, h);
      await previewTo(tester, fakeZ);
      await tester.longPress(find.byKey(const Key('slide-to-confirm')));
      await tester.pumpAndSettle();
      expect(
        find.text('Preparing private sending (52 MB, once)'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('params-unset')), findsNothing);
      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('params-download')))
            .onPressed,
        isNotNull,
      );
      // "Not now": nothing sent, the preview stays.
      await tester.tap(find.byKey(const Key('params-cancel')));
      await tester.pumpAndSettle();
      expect(h.api.calls.where((c) => c.startsWith('yecConfirm')), isEmpty);
      expect(find.byKey(const Key('slide-to-confirm')), findsOneWidget);
      // Again: Download with no address set asks the core for its standard sources (empty base URL).
      await tester.longPress(find.byKey(const Key('slide-to-confirm')));
      await tester.pumpAndSettle();
      expect(h.state.settings.paramsUrl, '');
      await tester.tap(find.byKey(const Key('params-download')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('downloadParams '));
      expect(h.api.calls, contains('yecConfirm p1'));
      expect(find.text('Sent'), findsWidgets);
    },
  );

  testWidgets(
    'send: a failed parameter download (the core reports it as the last event) shows on the sheet',
    (tester) async {
      final h = Harness(withWallet: true);
      h.secrets.write(
        'settings',
        const WalletSettings(
          server: '127.0.0.1:9267',
          plain: true,
          network: NetworkId.regtest,
          trustAccepted: true,
          paramsUrl: 'https://params.example/',
        ).encode(),
      );
      h.api.balancesAnswer = synced;
      h.api.yecFunding = YecFunding.shielded;
      h.api.yecConfirmError = const YewError(
        kind: ErrorKind.paramsMissing,
        message: 'proving parameters missing',
      );
      final ctl = StreamController<ParamsProgress>();
      h.api.paramsController = ctl;
      await openSendYec(tester, h);
      await previewTo(tester, fakeZ);
      await tester.longPress(find.byKey(const Key('slide-to-confirm')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('params-download')));
      await tester.pump();
      ctl.add(
        const ParamsProgress(
          file: '',
          doneBytes: 0,
          totalBytes: 0,
          finished: false,
          error: 'The proving parameters are already downloading.',
        ),
      );
      await ctl.close();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('params-progress')), findsNothing);
      expect(
        tester.widget<Text>(find.byKey(const Key('params-error'))).data,
        'The proving parameters are already downloading.',
      );
      expect(find.text('Try again'), findsOneWidget);
      expect(h.api.calls.where((c) => c == 'yecConfirm p1').length, 1);
    },
  );

  testWidgets(
    'send: the params sheet shows progress, and a core that finds them missing gets the sheet once',
    (tester) async {
      final h = Harness(withWallet: true);
      h.secrets.write(
        'settings',
        const WalletSettings(
          server: '127.0.0.1:9267',
          plain: true,
          network: NetworkId.regtest,
          trustAccepted: true,
          paramsUrl: 'https://params.example/',
        ).encode(),
      );
      h.api.balancesAnswer = synced;
      h.api.yecFunding = YecFunding.shielded;
      h.api.yecConfirmError = const YewError(
        kind: ErrorKind.paramsMissing,
        message: 'proving parameters missing',
      );
      final ctl = StreamController<ParamsProgress>();
      h.api.paramsController = ctl;
      await openSendYec(tester, h);
      await previewTo(tester, fakeZ);
      await tester.longPress(find.byKey(const Key('slide-to-confirm')));
      await tester.pumpAndSettle();
      expect(
        find.text('Preparing private sending (52 MB, once)'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('params-download')));
      await tester.pump();
      ctl.add(
        const ParamsProgress(
          file: 'sapling-spend.params',
          doneBytes: 25000000,
          totalBytes: 51551256,
          finished: false,
          error: '',
        ),
      );
      await tester.pump();
      expect(find.byKey(const Key('params-progress')), findsOneWidget);
      expect(find.text('25.0 of 51.6 MB'), findsOneWidget);
      ctl.add(
        const ParamsProgress(
          file: 'sapling-output.params',
          doneBytes: 51551256,
          totalBytes: 51551256,
          finished: true,
          error: '',
        ),
      );
      await ctl.close();
      await tester.pumpAndSettle();
      expect(h.api.calls.where((c) => c == 'yecConfirm p1').length, 2);
      expect(find.text('Sent'), findsWidgets);
    },
  );

  testWidgets(
    'settings: private sending files use the standard source unless an address is set',
    (tester) async {
      final h = Harness(withWallet: true);
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('settings')));
      await tester.pumpAndSettle();
      expect(
        find.text('Standard source (the one ycashd uses)'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('params-url')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('params-url-field')),
        'https://params.example/',
      );
      await tester.tap(find.byKey(const Key('params-url-save')));
      await tester.pumpAndSettle();
      expect(find.text('https://params.example/'), findsOneWidget);
      expect(
        WalletSettings.decode((await h.secrets.read('settings'))!).paramsUrl,
        'https://params.example/',
      );
    },
  );

  testWidgets('history: private rows carry a lock; tapping shows the message', (
    tester,
  ) async {
    final h = Harness(withWallet: true);
    h.api.historyAnswer = [
      HistoryItem(
        txid: 'ee' * 32,
        height: 480,
        pending: false,
        yecDeltaZat: 25000000,
        yedDeltaCents: 0,
        label: 'received YEC',
        verdict: '',
        kind: '',
        hasPayload: false,
        shielded: true,
        memo: 'for the bike, thanks!',
      ),
      HistoryItem(
        txid: 'ef' * 32,
        height: 460,
        pending: false,
        yecDeltaZat: 50000000,
        yedDeltaCents: 0,
        label: 'received YEC (public)',
        verdict: '',
        kind: '',
        hasPayload: false,
        shielded: false,
        memo: '',
      ),
    ];
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('tab-history')));
    await tester.pumpAndSettle();
    expect(find.byKey(Key('lock-${'ee' * 32}')), findsOneWidget);
    expect(find.byKey(Key('lock-${'ef' * 32}')), findsNothing);
    expect(find.text('for the bike, thanks!'), findsNothing);
    await tester.tap(find.text('received YEC'));
    await tester.pumpAndSettle();
    expect(find.text('for the bike, thanks!'), findsOneWidget);
    expect(
      find.text('has a private part, hidden on the chain'),
      findsOneWidget,
    );
  });

  testWidgets(
    'mint: short of public YEC with a private balance: "Move YEC to public first"',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = const Balances(
        yecZat: 100000,
        yecReservedZat: 0,
        yecPendingZat: 0,
        yedCents: 0,
        yedPendingCents: 0,
        priceMicroUsd: 520000,
        heldCount: 0,
        syncHeight: 484,
        yedSendMinZat: 21000,
        yecShieldedZat: 200000000,
        yecShieldedSpendableZat: 200000000,
        yecShieldedPendingZat: 0,
        shieldedScannedHeight: 484,
        shieldedSendable: true,
        yecPqZat: 0,
        yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
      );
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('tab-yellowback')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('mint')));
      await tester.pumpAndSettle();
      // beta2 D-3: the "Fund from" chooser offers the private balance, with its spendable YEC
      await tester.tap(find.byKey(const Key('mint-from')));
      await tester.pumpAndSettle();
      expect(find.text('Private · 2.00000000 YEC'), findsWidgets);
      await tester.tap(find.text('Public · 0.00100000 YEC').last);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('amount')), '25');
      await tester.tap(find.byKey(const Key('estimate')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('mintEstimate 2500 48'));
      // the chooser puts the hint below the fold
      await tester.scrollUntilVisible(
        find.byKey(const Key('move-public-open')),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(
        find.text(
          'Not enough YEC: this mint needs 0.95023000 YEC and your public balance has 0.00100000 YEC.',
        ),
        findsOneWidget,
      );
      expect(find.text('Move YEC to public first'), findsOneWidget);
      expect(
        find.textContaining(
          'Minting from the public balance uses public YEC, and 2.00000000 YEC is in your private balance.',
        ),
        findsOneWidget,
      );
      // ... and names the other way out: funding the mint from the private balance
      expect(
        find.text(
          'Or choose "Private · 2.00000000 YEC" under Fund from: this mint can be funded from your private balance.',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'mint: funded from the private balance and still short: the shortfall names the private balance, no "Move YEC to public"',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = const Balances(
        yecZat: 100000,
        yecReservedZat: 0,
        yecPendingZat: 0,
        yedCents: 0,
        yedPendingCents: 0,
        priceMicroUsd: 520000,
        heldCount: 0,
        syncHeight: 484,
        yedSendMinZat: 21000,
        yecShieldedZat: 50000000,
        yecShieldedSpendableZat: 50000000,
        yecShieldedPendingZat: 0,
        shieldedScannedHeight: 484,
        shieldedSendable: true,
        yecPqZat: 0,
        yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
      );
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('tab-yellowback')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('mint')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('mint-from')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Private · 0.50000000 YEC').last);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('amount')), '25');
      await tester.tap(find.byKey(const Key('estimate')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('mintEstimate 2500 48 from private'));
      await tester.scrollUntilVisible(
        find.byKey(const Key('unaffordable')),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(
        find.text(
          'Not enough YEC: this mint needs 0.95023000 YEC and your private balance has 0.50000000 YEC.',
        ),
        findsOneWidget,
      );
      // moving private YEC to public would not fund a mint from the private balance
      await tester.scrollUntilVisible(
        find.byKey(const Key('promise')),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(find.byKey(const Key('move-public')), findsNothing);
    },
  );

  testWidgets(
    'send YED: no public YEC for the fee but a private balance: the same hint',
    (tester) async {
      final h = Harness(withWallet: true);
      h.api.balancesAnswer = const Balances(
        yecZat: 0,
        yecReservedZat: 0,
        yecPendingZat: 0,
        yedCents: 5000,
        yedPendingCents: 0,
        heldCount: 0,
        syncHeight: 484,
        yedSendMinZat: 21000,
        yecShieldedZat: 30000000,
        yecShieldedSpendableZat: 30000000,
        yecShieldedPendingZat: 0,
        shieldedScannedHeight: 484,
        shieldedSendable: true,
        yecPqZat: 0,
        yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
      );
      h.api.yedPreviewError = const YewError(
        kind: ErrorKind.needYecForFees,
        message:
            'You need about 0.00021000 YEC to send YED. Receive YEC first.',
      );
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('send')));
      await tester.pumpAndSettle();
      await previewTo(tester, 'yr1recipient', amount: '1');
      expect(find.text('Move YEC to public first'), findsOneWidget);
      expect(
        find.textContaining('Sending YED uses public YEC'),
        findsOneWidget,
      );
    },
  );
}
