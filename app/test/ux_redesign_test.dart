// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The UX redesign's packages P3 (Home, navigation, YED gating), P4 (Send and Move) and P5
// (Settings › This network), over the fake (wt/yew-ux-redesign-plan.md §5).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/screens/network.dart';
import 'package:yew_app/screens/send.dart' show noDepositShortText;

import 'fake_wallet_api.dart';

Balances balances({int public = 150000000, int private = 0, int falcon = 0, int slh = 0, int bonsai = 0}) => Balances(
  yecZat: public,
  yecReservedZat: 105000,
  yecPendingZat: 0,
  yedCents: 5000,
  yedPendingCents: 0,
  heldCount: 0,
  syncHeight: 484,
  yedSendMinZat: 21000,
  yecShieldedZat: private,
  yecShieldedSpendableZat: private,
  yecShieldedPendingZat: 0,
  shieldedScannedHeight: 484,
  shieldedSendable: true,
  yecPqZat: falcon + slh + bonsai,
  pqCoins: const [],
  yecPqSlhZat: slh,
  yecPqFalconZat: falcon,
  yecPqBonsaiZat: bonsai,
  yecStagedForMintZat: 0,
  yecMultisigZat: 0,
  yecPqTotalZat: falcon + slh + bonsai,
);

/// Regtest with post-quantum and Vault active from block 1, no-deposit as given.
NetworkFeatures regtestFeatures({bool yedArmed = false, bool noDeposit = false, bool vault = true}) => networkFeaturesOf(
  pq: feature('pqaddresses', FeatureState.active, 1),
  bonsai: feature('bonsai', FeatureState.active, 1),
  saplingNoDeposit: noDeposit ? feature('saplingnodeposit', FeatureState.active, 300) : null,
  vault: vault ? feature('vault', FeatureState.active, 1) : null,
  yedArmed: yedArmed,
);

const bonsaiAddr = 'rqbBonsai8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6yb';
const bonsaiSource = PqSource(address: bonsaiAddr, scheme: 3, schemeName: 'Bonsai', balanceZat: 200000000);
const falconSource = PqSource(address: fakePqFalcon, scheme: 2, schemeName: 'FN-DSA-512', balanceZat: 300000000);
const slhSource = PqSource(address: fakePqSlh, scheme: 1, schemeName: 'SLH-DSA-SHA2-128s', balanceZat: 900000000);

double dy(WidgetTester tester, String key) => tester.getTopLeft(find.byKey(Key(key))).dy;

Future<void> openSend(WidgetTester tester, Harness h) async {
  await h.pump(tester);
  await tester.tap(find.byKey(const Key('send')));
  await tester.pumpAndSettle();
}

void main() {
  group('P3 Home, navigation, YED gating', () {
    testWidgets('P3.1: YED not armed: no YED card, no Yellowback tab, no Mint or Claimable anywhere', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      await h.pump(tester);
      expect(find.byKey(const Key('yed-card')), findsNothing);
      expect(find.text('YED'), findsNothing);
      expect(find.byKey(const Key('tab-yellowback')), findsNothing);
      expect(find.byKey(const Key('mint')), findsNothing);
      expect(find.byKey(const Key('claimable')), findsNothing);
      expect(find.text('Yellowback'), findsNothing);
      // the fee reserve is a YED matter: not on Home either
      expect(find.textContaining('reserved for fees'), findsNothing);
    });

    testWidgets('P3.2: YED armed (regtest): the YED card below YEC, the tab, Mint and Claimable', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures(yedArmed: true);
      await h.pump(tester);
      expect(find.byKey(const Key('yed-card')), findsOneWidget);
      expect(dy(tester, 'yed-card'), greaterThan(dy(tester, 'yec-card')));
      await tester.tap(find.byKey(const Key('tab-yellowback')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('mint')), findsOneWidget);
      expect(find.byKey(const Key('claimable')), findsOneWidget);
    });

    testWidgets('P3.3: the YEC groups: Falcon, SLH-DSA, Bonsai, then Private, then Public', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(private: 1000, falcon: 2000, slh: 3000, bonsai: 4000);
      await h.pump(tester);
      final places = ['place-quantumSafe', 'place-private', 'place-older'].map((k) => dy(tester, k)).toList();
      expect(places[1], greaterThan(places[0]));
      expect(places[2], greaterThan(places[1]));
      await tester.tap(find.byKey(const Key('balance-details')));
      await tester.pumpAndSettle();
      final order = ['yec-pq-falcon', 'yec-pq-slh', 'yec-pq-bonsai', 'yec-private', 'yec-public'].map((k) => dy(tester, k)).toList();
      for (var i = 1; i < order.length; i++) {
        expect(order[i], greaterThan(order[i - 1]));
      }
    });

    testWidgets('P3.4: the Bonsai balance renders once in the details, no signature count above 50 % left', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(bonsai: 4000);
      h.api.bonsaiKeysAnswer = const [BonsaiKeyInfo(index: 0, address: bonsaiAddr, signaturesUsed: 52, signaturesLeft: 2097100, signatureLimit: 2097152)];
      await h.pump(tester);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('balance-details')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('yec-pq-bonsai')), findsOneWidget);
      expect(find.textContaining('signatures left'), findsNothing);
    });

    testWidgets('P3.5: a Vaults tab only with the vault upgrade active and a vault held', (tester) async {
      final h = Harness(withWallet: true);
      h.api.vaultsAnswer = [h.api.vault(txid: 'ab' * 32)];
      h.api.networkFeaturesAnswer = regtestFeatures();
      await h.pump(tester);
      expect(find.byKey(const Key('tab-yellowback')), findsOneWidget);
      expect(find.text('Vaults'), findsOneWidget);
      await tester.tap(find.byKey(const Key('tab-yellowback')));
      await tester.pumpAndSettle();
      expect(find.byKey(Key('vault-${'ab' * 32}')), findsOneWidget);
      expect(find.byKey(const Key('mint')), findsNothing);
      expect(find.byKey(const Key('claimable')), findsNothing);
      // vault upgrade not active: no third tab
      h.api.networkFeaturesAnswer = regtestFeatures(vault: false);
      await h.state.refresh();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tab-yellowback')), findsNothing);
    });

    testWidgets('P3.6: the tagline and History name YEC first; a YEC-only server is not an error', (tester) async {
      final h = Harness();
      h.api.yellowbackPresent = false;
      await h.pump(tester);
      expect(find.text('A wallet for Ycash (YEC).'), findsOneWidget);
      expect(find.textContaining('Yellowback (YED)'), findsNothing);
      await tester.tap(find.byKey(const Key('create')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(find.byKey(const Key('next')), 200, scrollable: find.byType(Scrollable).first);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('trust-check')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('next')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('server')), '10.0.2.2:9267');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('probe')));
      await tester.pumpAndSettle();
      expect(find.text('This server serves YEC. It offers no Yellowback service, so YED is not shown.'), findsOneWidget);
      expect(find.textContaining('no usable Yellowback service'), findsNothing);
      expect(tester.widget<FilledButton>(find.byKey(const Key('next'))).onPressed, isNotNull);
    });

    testWidgets('P3.6: History names YEC only where YED is not armed', (tester) async {
      final w = Harness(withWallet: true);
      w.api.networkFeaturesAnswer = regtestFeatures();
      await w.pump(tester);
      await tester.tap(find.byKey(const Key('tab-history')));
      await tester.pumpAndSettle();
      expect(find.text('Nothing yet. Receive YEC to see it here.'), findsOneWidget);
    });
  });

  group('P4 Send and Move', () {
    testWidgets('P4.1: YED not armed: no asset toggle, the screen is YEC', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      await openSend(tester, h);
      expect(find.byKey(const Key('asset-toggle')), findsNothing);
      expect(find.text('Amount in YEC'), findsOneWidget);
      expect(find.byKey(const Key('from')), findsOneWidget);
    });

    testWidgets('P4.2: the source list: Automatic, then each source with its balance and fee class', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(private: 90000000, falcon: 300000000, slh: 900000000);
      h.api.pqSourcesAnswer = const [falconSource, slhSource];
      await openSend(tester, h);
      expect(find.text('0.90000000 YEC private · 1.50000000 YEC public · 3.00000000 YEC Falcon · 9.00000000 YEC SLH-DSA'), findsOneWidget);
      await tester.tap(find.byKey(const Key('from')));
      await tester.pumpAndSettle();
      expect(find.text('Automatic: private, public, then post-quantum'), findsWidgets);
      expect(find.textContaining('Private · 0.90000000 YEC (to a post-quantum address) · low fee'), findsOneWidget);
      expect(find.textContaining(RegExp(r'^Post-quantum FN-DSA-512 · .* · 3\.00000000 YEC · low fee$')), findsOneWidget);
      expect(find.textContaining(RegExp(r'^Post-quantum SLH-DSA-SHA2-128s · .* · 9\.00000000 YEC · highest fee, slower signing$')), findsOneWidget);
    });

    testWidgets('P4.3: a Bonsai source preview shows the signatures left after the send', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(bonsai: 200000000);
      h.api.pqSourcesAnswer = const [bonsaiSource];
      h.api.bonsaiKeysAnswer = const [BonsaiKeyInfo(index: 0, address: bonsaiAddr, signaturesUsed: 2, signaturesLeft: 2097150, signatureLimit: 2097152)];
      await openSend(tester, h);
      await tester.tap(find.byKey(const Key('from')));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('Bonsai (test networks only)').last);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('address')), fakeS);
      await tester.enterText(find.byKey(const Key('amount')), '0.5');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('pqPreview $bonsaiAddr $fakeS 50000000'));
      expect(find.text('at least 2097149 after this send'), findsOneWidget);
    });

    testWidgets('P4.4: a ys1 recipient under no-deposit: too little private is refused before the preview; enough is paid by Automatic; other sources are disabled', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures(noDeposit: true);
      h.api.balancesAnswer = balances(private: 40000000, falcon: 300000000);
      h.api.pqSourcesAnswer = const [falconSource];
      await openSend(tester, h);
      await tester.enterText(find.byKey(const Key('address')), fakeZ);
      await tester.enterText(find.byKey(const Key('amount')), '0.5');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(find.text(noDepositShortText(40000000)), findsOneWidget);
      expect(find.text('Only your private balance can pay a private address on this network. You have 0.40000000 YEC private.'), findsOneWidget);
      expect(h.api.calls.where((c) => c.startsWith('yecPreview') || c.startsWith('pqPreview')), isEmpty);
      // the other sources are disabled for this recipient
      await tester.tap(find.byKey(const Key('from')));
      await tester.pumpAndSettle();
      final items = tester.widgetList<DropdownMenuItem<String?>>(find.byType(DropdownMenuItem<String?>));
      expect(items.where((i) => i.value != null).every((i) => !i.enabled), isTrue);
      expect(items.firstWhere((i) => i.value == null).enabled, isTrue);
      await tester.tap(find.text('Automatic: private, public, then post-quantum').last);
      await tester.pumpAndSettle();
      // enough private YEC: the private balance's path
      await tester.enterText(find.byKey(const Key('amount')), '0.3');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('yecPreview $fakeZ 30000000 false'));
      expect(h.api.calls.where((c) => c.startsWith('pqPreview')), isEmpty);
    });

    testWidgets('D3a: Automatic pays from Falcon first, then SLH-DSA, when private and public fall short', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(public: 1000, falcon: 300000000, slh: 900000000);
      h.api.pqSourcesAnswer = const [slhSource, falconSource];
      h.api.yecPreviewError = const YewError(kind: ErrorKind.needYecForFees, message: 'insufficient-yec: need 200001000 zat, have 1000 zat available');
      await openSend(tester, h);
      await tester.enterText(find.byKey(const Key('address')), fakeS);
      await tester.enterText(find.byKey(const Key('amount')), '2');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, containsAllInOrder(['yecPreview $fakeS 200000000 false', 'pqPreviewAuto $fakeS 200000000', 'pqPreview $fakePqFalcon $fakeS 200000000']));
      expect(find.byKey(const Key('pq-preview')), findsOneWidget);
      // more than the Falcon address holds: the SLH-DSA address pays
      await tester.tap(find.byKey(const Key('cancel')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('amount')), '5');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('pqPreview $fakePqSlh $fakeS 500000000'));
      expect(find.byKey(const Key('pq-preview')), findsOneWidget);
    });

    testWidgets('D3a: Falcon and Bonsai: Falcon is preferred; above the Falcon balance Bonsai pays', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(public: 0, falcon: 300000000, bonsai: 2000000000);
      h.api.pqSourcesAnswer = const [PqSource(address: bonsaiAddr, scheme: 3, schemeName: 'Bonsai', balanceZat: 2000000000), falconSource];
      h.api.yecPreviewError = const YewError(kind: ErrorKind.needYecForFees, message: 'insufficient-yec: need 100001000 zat, have 0 zat available');
      await openSend(tester, h);
      await tester.enterText(find.byKey(const Key('address')), fakeS);
      await tester.enterText(find.byKey(const Key('amount')), '1');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls.where((c) => c.startsWith('pqPreview ')), ['pqPreview $fakePqFalcon $fakeS 100000000']);
      await tester.tap(find.byKey(const Key('cancel')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('amount')), '5');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls.last, 'pqPreview $bonsaiAddr $fakeS 500000000');
    });

    testWidgets('D3a, the device case: YED not armed, 20 YEC on Bonsai only, 5 YEC to Falcon on Automatic: Bonsai pays at its own fee, no 1000 zat quote', (tester) async {
      // the lead's iPhone: 402 x 874 points
      tester.view.physicalSize = const Size(402 * 3, 874 * 3);
      tester.view.devicePixelRatio = 3;
      addTearDown(tester.view.reset);
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(public: 0, bonsai: 2000000000);
      h.api.pqSourcesAnswer = const [PqSource(address: bonsaiAddr, scheme: 3, schemeName: 'Bonsai', balanceZat: 2000000000)];
      h.api.yecPreviewError = const YewError(kind: ErrorKind.needYecForFees, message: 'insufficient-yec: need 500001000 zat, have 0 zat available');
      await openSend(tester, h);
      // the From chooser is on screen, with the Bonsai row
      expect(find.byKey(const Key('from')).hitTestable(), findsOneWidget);
      await tester.tap(find.byKey(const Key('from')));
      await tester.pumpAndSettle();
      expect(find.textContaining('Bonsai (test networks only) · rqbBon…v6yb · 20.00000000 YEC'), findsWidgets);
      await tester.tap(find.text('Automatic: private, public, then post-quantum').last);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('address')), fakePqFalcon);
      await tester.enterText(find.byKey(const Key('amount')), '5');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, containsAllInOrder(['pqPreviewAuto $fakePqFalcon 500000000', 'pqPreview $bonsaiAddr $fakePqFalcon 500000000']));
      expect(find.byKey(const Key('pq-preview')), findsOneWidget);
      expect(find.text('0.00026500 YEC'), findsOneWidget);
      expect(find.textContaining('5.00001000'), findsNothing);
      expect(find.textContaining('Not enough YEC'), findsNothing);
      // D2: no YED text while YED is not armed
      expect(find.textContaining('YED'), findsNothing);
      expect(find.textContaining('fee reserve'), findsNothing);
      expect(find.byKey(const Key('show-receive')), findsNothing);
    });

    testWidgets('D3a: post-quantum YEC that no one address can pay: the shortfall in YEC, no public-path fee quoted', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(public: 0, bonsai: 2000000000);
      h.api.pqSourcesAnswer = const [PqSource(address: bonsaiAddr, scheme: 3, schemeName: 'Bonsai', balanceZat: 2000000000)];
      h.api.yecPreviewError = const YewError(kind: ErrorKind.needYecForFees, message: 'insufficient-yec: need 2500001000 zat, have 0 zat available');
      await openSend(tester, h);
      await tester.enterText(find.byKey(const Key('address')), fakePqFalcon);
      await tester.enterText(find.byKey(const Key('amount')), '25');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('pqPreviewAuto $fakePqFalcon 2500000000'));
      expect(
        find.text('Not enough YEC: one send pays from one place, and none holds 25.00000000 YEC plus its fee. The most one place holds is 20.00000000 YEC.'),
        findsOneWidget,
      );
      expect(find.textContaining('25.00001000'), findsNothing);
      expect(find.textContaining('zat'), findsNothing);
    });

    testWidgets('D3a: legacy only is unchanged: the public path, its shortfall with its fee, no post-quantum call', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(public: 100000000);
      h.api.yecPreviewError = const YewError(kind: ErrorKind.needYecForFees, message: 'insufficient-yec: need 200001000 zat, have 100000000 zat available');
      await openSend(tester, h);
      await tester.enterText(find.byKey(const Key('address')), fakeS);
      await tester.enterText(find.byKey(const Key('amount')), '2');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(find.text('Not enough YEC: this send needs 2.00001000 YEC with its fee, and 1.00000000 YEC is private and public.'), findsOneWidget);
      // with enough public YEC the public path pays, nothing post-quantum is asked
      h.api.yecPreviewError = null;
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls.where((c) => c.startsWith('pqPreview')), isEmpty);
      expect(h.api.calls.last, 'yecPreview $fakeS 200000000 false');
    });

    testWidgets('YED armed: the send-everything switch names the fee reserve', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures(yedArmed: true);
      await openSend(tester, h);
      await tester.tap(find.text('YEC'));
      await tester.pumpAndSettle();
      expect(find.text('Send everything, including the fee reserve'), findsOneWidget);
      expect(find.text('Leaves no YEC to send YED with'), findsOneWidget);
    });

    testWidgets('the 100 post-quantum input limit: the refusal says what to do in the app, nothing is previewed', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures();
      h.api.balancesAnswer = balances(slh: 900000000);
      h.api.pqSourcesAnswer = const [slhSource];
      h.api.pqPreviewError = const YewError(kind: ErrorKind.refused, message: "This send needs 140 post-quantum inputs, more than the 100 one transaction may carry; combine the address's coins first with z_mergetoaddress");
      await openSend(tester, h);
      await tester.tap(find.byKey(const Key('from')));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('Post-quantum SLH-DSA-SHA2-128s').last);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('address')), fakeS);
      await tester.enterText(find.byKey(const Key('amount')), '8');
      await tester.tap(find.byKey(const Key('preview')));
      await tester.pumpAndSettle();
      expect(find.text("This send needs 140 post-quantum coins, more than the 100 one transaction may carry. Send a smaller amount, or first move part of this address's YEC to your own Falcon address in smaller sends."), findsOneWidget);
      expect(find.textContaining('z_mergetoaddress'), findsNothing);
      expect(find.byKey(const Key('slide-to-confirm')), findsNothing);
    });

    testWidgets('P4.5: Move has no "To private" under no-deposit and has "To Falcon" where Falcon is active', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures(noDeposit: true);
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('move')));
      await tester.pumpAndSettle();
      expect(find.text('To private'), findsNothing);
      expect(find.text('To public'), findsOneWidget);
      await tester.tap(find.text('To Falcon'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('move-all')), findsNothing);
      await tester.enterText(find.byKey(const Key('move-amount')), '1');
      await tester.tap(find.byKey(const Key('move-preview')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('yecPreview $fakePqFalcon 100000000 false'));
      expect(find.text('your Falcon address'), findsOneWidget);
      await tester.longPress(find.byKey(const Key('slide-to-confirm')));
      await tester.pumpAndSettle();
      expect(h.api.calls, contains('yecConfirm p1'));
      expect(find.text('It shows in Falcon after the next block.'), findsOneWidget);
    });

    testWidgets('P4.5: without no-deposit and post-quantum, Move keeps To private and To public only', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = networkFeaturesOf();
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('move')));
      await tester.pumpAndSettle();
      expect(find.text('To private'), findsOneWidget);
      expect(find.text('To Falcon'), findsNothing);
    });
  });

  group('P5 This network', () {
    Future<void> openNetwork(WidgetTester tester, Harness h) async {
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('this-network')));
      await tester.pumpAndSettle();
    }

    String state(WidgetTester tester, String key) =>
        (tester.widget<ListTile>(find.byKey(Key('network-$key'))).subtitle as Text).data!;

    testWidgets('P5.1/P5.2: mainnet: Sapling and legacy active, the rest not on this network, Bonsai absent', (tester) async {
      final h = Harness(withWallet: true, network: NetworkId.mainnet);
      h.api.networkFeaturesAnswer = mainnetFeatures;
      await openNetwork(tester, h);
      expect(state(tester, 'sapling'), 'Active');
      expect(state(tester, 'legacy'), 'Active');
      for (final k in ['falcon', 'slhdsa', 'multisig', 'sharedsignatures', 'saplingnodeposit', 'coinbasestep1', 'coinbasestep2', 'vault']) {
        expect(state(tester, k), 'Not on this network', reason: k);
      }
      expect(state(tester, 'yed'), 'Not armed');
      expect(find.byKey(const Key('network-bonsai')), findsNothing);
      expect(find.textContaining('Bonsai'), findsNothing);
    });

    testWidgets('P5.1: the fast testnet before Bonsai: heights of what is active and scheduled', (tester) async {
      final h = Harness(withWallet: true, network: NetworkId.testnet);
      h.api.networkFeaturesAnswer = fastTestnetFeatures(536300);
      await openNetwork(tester, h);
      expect(find.text('As of block 536300, the next block'), findsOneWidget);
      expect(state(tester, 'falcon'), 'Active since block 510400');
      expect(state(tester, 'vault'), 'Active since block 510400');
      expect(state(tester, 'bonsai'), 'Scheduled: from block 543210');
      expect(state(tester, 'multisig'), 'Scheduled: from block 543210');
      expect(state(tester, 'saplingnodeposit'), 'Active since block 536224');
      expect(state(tester, 'sapling'), 'Active · receives from private (Sapling) addresses only since block 536224');
      expect(state(tester, 'yed'), 'Not armed');
    });

    testWidgets('P5.1: regtest with YED armed', (tester) async {
      final h = Harness(withWallet: true);
      h.api.networkFeaturesAnswer = regtestFeatures(yedArmed: true);
      await openNetwork(tester, h);
      expect(state(tester, 'falcon'), 'Active');
      expect(state(tester, 'bonsai'), 'Active');
      expect(state(tester, 'saplingnodeposit'), 'Not on this network');
      expect(state(tester, 'yed'), 'Armed');
    });

    test('P5.1: one row per item, in the table order', () {
      expect(networkRows(fastTestnetFeatures(543210), NetworkId.testnet).map((r) => r.key), [
        'sapling', 'legacy', 'falcon', 'slhdsa', 'bonsai', 'multisig', 'sharedsignatures', 'saplingnodeposit', 'coinbasestep1', 'coinbasestep2', 'vault', 'yed',
      ]);
    });

    testWidgets('P5.3: About keeps the raw server and branch rows', (tester) async {
      final h = Harness(withWallet: true);
      await h.pump(tester);
      await tester.tap(find.byKey(const Key('settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('about')));
      await tester.pumpAndSettle();
      expect(find.text('server'), findsOneWidget);
      expect(find.text('chain'), findsOneWidget);
      expect(find.textContaining('branch'), findsOneWidget);
    });
  });
}
