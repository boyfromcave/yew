// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/api/wallet_api.dart';

import 'fake_wallet_api.dart';

Future<void> openMint(WidgetTester tester, Harness h) async {
  await h.pump(tester);
  await tester.tap(find.byKey(const Key('tab-yellowback')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('mint')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('estimate shows the collateral, fees and heights; start records the row and shows its progress', (tester) async {
    final h = Harness(withWallet: true);
    await openMint(tester, h);
    expect(find.byKey(const Key('two-step')), findsOneWidget);
    expect(find.text('1.50105000 YEC available for collateral and fees'), findsOneWidget);
    // The picker: class B sets the lock to the class's shortest length.
    await tester.tap(find.textContaining('B · 97'));
    await tester.pumpAndSettle();
    expect(find.text('97'), findsOneWidget);
    await tester.tap(find.textContaining('A · 48'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('amount')), '25');
    await tester.tap(find.byKey(const Key('estimate')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintEstimate 2500 48'));
    expect(find.text('\$25.00'), findsOneWidget);
    expect(find.text('0.95000000 YEC'), findsOneWidget); // collateral
    expect(find.text('class A · 48 blocks'), findsOneWidget);
    // In-term claims: the term's end, not a lock; claimable at the threshold at any height.
    expect(find.text('height 528'), findsOneWidget);
    expect(find.text('below 125 % of the debt'), findsOneWidget);
    // the protocol fee in dollars and YEC, charged again at the redeem (rpcversion 8); maxMint $100,000
    expect(find.text('\$1.00 · 0.00001000 YEC'), findsOneWidget);
    expect(find.text('Amount to mint (up to \$100000.00)'), findsOneWidget);
    expect(find.text('0.95023000 YEC'), findsOneWidget); // total
    expect(find.text('480 · window closes at 520'), findsOneWidget);
    expect(find.text('0, 1, 2'), findsOneWidget);
    expect(h.api.calls.where((c) => c.startsWith('mintStart')), isEmpty);
    // the fees in dollars below the promise: the redeem pays the protocol fee again (rpcversion 8)
    await tester.scrollUntilVisible(find.byKey(const Key('fee-note')), 200, scrollable: find.byType(Scrollable).first);
    expect(find.textContaining('Redeeming the vault pays the same \$1.00 again at that price'), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintStart 2500 48'));
    // The estimate shown is the estimate confirmed (audit G-2).
    expect(h.api.calls, contains('mintStart confirmed 95000000 1000 $fakeS A'));
    // The progress screen renders the CARRIER_SENT row: step one now, the rest to do.
    expect(find.text('Mint \$25.00'), findsOneWidget);
    expect(find.text('funding carrier'), findsOneWidget);
    expect(find.text('waiting for 1 confirmation'), findsOneWidget);
    expect(find.text('minting'), findsOneWidget);
    expect(find.text('CARRIER_SENT'), findsOneWidget);
    expect(find.byKey(const Key('finish')), findsNothing);
    expect(find.byKey(const Key('sweep')), findsNothing);
  });

  testWidgets('a confirmed carrier is finished by itself and the row moves to MAIN_SENT; DONE shows Done', (tester) async {
    final h = Harness(withWallet: true);
    h.api.mintsAnswer = [h.api.mintRow(id: 4, state: 'CARRIER_CONFIRMED')];
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('tab-yellowback')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mint-4')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintFinish 4'));
    expect(find.text('MAIN_SENT'), findsOneWidget);
    expect(find.textContaining('Sent. Waiting for one confirmation'), findsOneWidget);
    expect(find.byKey(const Key('done')), findsNothing);
    // The sync loop confirms it (the fake's table changes; a sync refreshes the screen).
    h.api.mintsAnswer = [h.api.mintRow(id: 4, state: 'DONE')];
    await tester.tap(find.byKey(const Key('sync')));
    await tester.pumpAndSettle();
    expect(find.text('DONE'), findsOneWidget);
    expect(find.textContaining('The mint confirmed'), findsOneWidget);
    expect(find.byKey(const Key('done')), findsOneWidget);
  });

  testWidgets('a finish fee above what the start accepted needs its own confirmation (review YEW-REVIEW-5 M2)', (tester) async {
    final h = Harness(withWallet: true);
    h.api.mintsAnswer = [h.api.mintRow(id: 4, state: 'CARRIER_CONFIRMED')];
    h.api.mintFinishError = 'unusual-fee: the fee changed after you confirmed, so nothing was sent. It is now 0.5 YEC for 900 bytes. You accepted 0.1 YEC for 900 bytes at the start (0.1 YEC at this size). To pay it, confirm again with the acknowledgement accept-unusual-fee:50000000:row:4; otherwise the carrier lapses at the end of its window and can then be swept back.';
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('tab-yellowback')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mint-4')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('unusual-fee-dialog')), findsOneWidget);
    expect(find.textContaining('You accepted 0.1 YEC'), findsOneWidget);
    expect(find.textContaining('accept-unusual-fee:'), findsNothing);
    // declined: nothing more is sent, the refusal stays
    await tester.tap(find.byKey(const Key('unusual-fee-cancel')));
    await tester.pumpAndSettle();
    expect(h.api.calls.where((c) => c.startsWith('mintFinish 4 ')), isEmpty);
    expect(find.text('CARRIER_CONFIRMED'), findsOneWidget);
    // a later attempt, accepted: the acknowledgement goes back with the finish
    h.api.mintsAnswer = [h.api.mintRow(id: 4, state: 'CARRIER_CONFIRMED', tip: 485)];
    await tester.tap(find.byKey(const Key('sync')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('unusual-fee-dialog')), findsOneWidget);
    await tester.tap(find.byKey(const Key('unusual-fee-accept')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintFinish 4 accept-unusual-fee:50000000:row:4'));
    expect(find.text('MAIN_SENT'), findsOneWidget);
  });

  testWidgets('a lapsed row shows "window closed, sweeping carrier" and the sweep action', (tester) async {
    final h = Harness(withWallet: true);
    h.api.mintsAnswer = [h.api.mintRow(id: 5, state: 'LAPSED', tip: 530)];
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('tab-yellowback')));
    await tester.pumpAndSettle();
    expect(find.text('window closed, sweeping carrier'), findsOneWidget);
    await tester.tap(find.byKey(const Key('mint-5')));
    await tester.pumpAndSettle();
    expect(find.text('window closed'), findsOneWidget);
    expect(find.text('sweeping carrier'), findsOneWidget);
    expect(h.api.calls.where((c) => c.startsWith('mintFinish')), isEmpty);
    await tester.tap(find.byKey(const Key('sweep')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintSweep 5'));
    expect(find.text('SWEEP_SENT'), findsOneWidget);
    expect(find.byKey(const Key('sweep')), findsNothing);
  });

  testWidgets('the gate refusal of the carrier surfaces verbatim and no row is shown', (tester) async {
    final h = Harness(withWallet: true);
    const refusal = 'gate: refused by the node\'s dry run: verdict "carrier-value", valid false, burned 0 cents, wouldBeRejected true, 0 unconfirmed input(s)';
    h.api.mintStartError = const YewError(kind: ErrorKind.gate, message: refusal);
    await openMint(tester, h);
    await tester.enterText(find.byKey(const Key('amount')), '10');
    await tester.tap(find.byKey(const Key('estimate')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    expect(find.text(refusal), findsOneWidget);
    expect(find.text('Mint \$10.00'), findsNothing);
    expect(h.state.mints, isEmpty);
  });

  testWidgets('an unaffordable estimate disables the start and says how much YEC is missing', (tester) async {
    final h = Harness(withWallet: true);
    h.api.balancesAnswer = const Balances(yecZat: 100000, yecReservedZat: 0, yecPendingZat: 0, yedCents: 0, yedPendingCents: 0, priceMicroUsd: 520000, heldCount: 0, syncHeight: 484, yedSendMinZat: 21000, yecShieldedZat: 0, yecShieldedSpendableZat: 0, yecShieldedPendingZat: 0, shieldedScannedHeight: 0, shieldedSendable: false, yecPqZat: 0, yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: []);
    await openMint(tester, h);
    await tester.enterText(find.byKey(const Key('amount')), '25');
    await tester.tap(find.byKey(const Key('estimate')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('unaffordable')), findsOneWidget);
    expect(find.text('Not enough YEC: this mint needs 0.95023000 YEC and your public balance has 0.00100000 YEC.'), findsOneWidget);
    // no private balance: nothing to move, no "Fund from" chooser to point at
    expect(find.byKey(const Key('mint-from')), findsNothing);
    expect(find.byKey(const Key('move-public')), findsNothing);
    await tester.tap(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    expect(h.api.calls.where((c) => c.startsWith('mintStart')), isEmpty);
  });

  testWidgets('beta2 D-3: the mint is funded from a chosen post-quantum address; the carrier fee is shown and passed back', (tester) async {
    final h = Harness(withWallet: true);
    h.api.pqSourcesAnswer = const [
      PqSource(address: fakePqSlh, scheme: 1, schemeName: 'SLH-DSA-SHA2-128s', balanceZat: 300000000),
    ];
    await openMint(tester, h);
    // each source with its balance
    await tester.tap(find.byKey(const Key('mint-from')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Public · 1.50105'), findsWidgets);
    await tester.tap(find.textContaining('Post-quantum SLH-DSA-SHA2-128s').last);
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('amount')), '25');
    await tester.tap(find.byKey(const Key('estimate')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintEstimate 2500 48 from $fakePqSlh'));
    await tester.scrollUntilVisible(find.byKey(const Key('carrier-fee')), 200, scrollable: find.byType(Scrollable).first);
    expect(find.byKey(const Key('mint-funded-from')), findsOneWidget);
    expect(find.textContaining('priced on its signature size'), findsOneWidget);
    await tester.scrollUntilVisible(find.byKey(const Key('start')), 200, scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintStart from $fakePqSlh carrier 18000'));
  });

  testWidgets('beta2 D-3: the mint is funded from the private balance; the notice and the carrier fee are shown and passed back', (tester) async {
    final h = Harness(withWallet: true);
    h.api.balancesAnswer = const Balances(yecZat: 150105000, yecReservedZat: 0, yecPendingZat: 0, yedCents: 0, yedPendingCents: 0, priceMicroUsd: 520000, heldCount: 0, syncHeight: 484, yedSendMinZat: 21000, yecShieldedZat: 400000000, yecShieldedSpendableZat: 400000000, yecShieldedPendingZat: 0, shieldedScannedHeight: 484, shieldedSendable: true, yecPqZat: 0, yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: []);
    await openMint(tester, h);
    // the chooser appears for the private balance alone
    await tester.tap(find.byKey(const Key('mint-from')));
    await tester.pumpAndSettle();
    await tester.tap(find.textContaining('Private · 4.00').last);
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('amount')), '25');
    await tester.tap(find.byKey(const Key('estimate')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintEstimate 2500 48 from private'));
    await tester.scrollUntilVisible(find.byKey(const Key('mint-private-notice')), 200, scrollable: find.byType(Scrollable).first);
    expect(find.text('your private balance'), findsOneWidget);
    expect(find.textContaining('spends private notes'), findsOneWidget);
    await tester.scrollUntilVisible(find.byKey(const Key('start')), 200, scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    // review YEW-REVIEW-8 M1: notes the wallet's store lacks need the go-ahead; cancel sends nothing
    h.api.noteLookupText = 'To spend older notes the app must ask the server for up to 1 transaction; the server can then tell which notes this payment spends. Nothing was sent.';
    await tester.tap(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('note-lookup-dialog')), findsOneWidget);
    expect(find.text(h.api.noteLookupText!), findsOneWidget);
    await tester.tap(find.byKey(const Key('note-lookup-cancel')));
    await tester.pumpAndSettle();
    expect(h.api.calls, isNot(contains('mintStart lookup')));
    expect(h.state.mints, isEmpty);
    await tester.tap(find.byKey(const Key('start')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('note-lookup-accept')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintStart from private carrier 18000'));
    expect(h.api.calls, contains('mintStart lookup'));
  });

  testWidgets('without post-quantum coins there is no funding chooser and the public balance funds the mint', (tester) async {
    final h = Harness(withWallet: true);
    await openMint(tester, h);
    expect(find.byKey(const Key('mint-from')), findsNothing);
    await tester.enterText(find.byKey(const Key('amount')), '25');
    await tester.tap(find.byKey(const Key('estimate')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('mintEstimate 2500 48'));
    expect(find.byKey(const Key('carrier-fee')), findsNothing);
  });
}
