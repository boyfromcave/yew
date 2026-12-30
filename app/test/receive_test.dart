// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/address_types.dart';
import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/screens/receive.dart';
import 'package:yew_app/state/secrets.dart';

import 'fake_wallet_api.dart';

/// The picker's rows, top to bottom, as `ReceiveKind` names.
List<String> rowOrder(WidgetTester tester) {
  final rows = find.descendant(of: find.byKey(const Key('receive-picker')), matching: find.byType(Card));
  return [for (final e in rows.evaluate()) (e.widget.key! as ValueKey<String>).value.substring('receive-row-'.length)];
}

Future<void> openReceive(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('receive')));
  await tester.pumpAndSettle();
}

Future<void> choose(WidgetTester tester, ReceiveKind kind) async {
  final row = find.byKey(Key('receive-row-${kind.name}'));
  await tester.ensureVisible(row);
  await tester.tap(row);
  await tester.pumpAndSettle();
}

int dots(WidgetTester tester, ReceiveKind kind, String rating) => tester.widget<RatingDots>(find.byKey(Key('rating-${kind.name}-$rating'))).value;

void main() {
  testWidgets('receive toggles to the legacy s… address and to the YED form where YED is armed, and asks for a new address', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    await openReceive(tester);
    expect(find.byKey(const Key('qr-text')), findsOneWidget);
    await choose(tester, ReceiveKind.yed);
    expect(find.text(fakeYe), findsOneWidget);
    expect(find.text(fakeS), findsNothing);
    expect(find.text("m/44'/347'/0'/0/0"), findsOneWidget);
    // C-10: the YED receive form is the holder key, never the vault owner's post-quantum address.
    expect(find.textContaining('A vault-owner address (53 characters) is never a receive address.'), findsOneWidget);
    expect(find.text(fakeOwnerPq), findsNothing);

    await choose(tester, ReceiveKind.transparent);
    expect(find.text(fakeS), findsOneWidget);
    expect(find.text(fakeYe), findsNothing);

    await tester.ensureVisible(find.byKey(const Key('new-address')));
    await tester.tap(find.byKey(const Key('new-address')));
    await tester.pumpAndSettle();
    expect(h.api.fresh, 1);
  });

  // beta2 D-8, D-9: the post-quantum rows, the scheme visible in the name and the prefix.
  testWidgets('receive offers the post-quantum addresses with the scheme named', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    await openReceive(tester);
    expect(find.text(fakePqFalcon), findsOneWidget);
    expect(fakePqFalcon.startsWith('rqf'), isTrue);
    expect(find.text('Falcon · rqf…'), findsOneWidget);
    expect(find.textContaining('post-quantum FN-DSA-512 (Falcon) address'), findsOneWidget);
    expect(find.text("m/44'/347'/0'/0/0 (FN-DSA-512)"), findsOneWidget);
    await choose(tester, ReceiveKind.pqSlh);
    expect(find.text('SLH-DSA · rqs…'), findsOneWidget);
    expect(find.text(fakePqSlh), findsOneWidget);
    expect(find.text(fakePqFalcon), findsNothing);
    expect(find.textContaining('~7.9 KB signature, so its fees are the largest'), findsOneWidget);
    // beta4: never a mining payout address
    expect(find.byKey(const Key('pq-mining-warning')), findsOneWidget);
    expect(find.textContaining('Not for mining payouts'), findsOneWidget);
  });

  // P1.4: the post-quantum addresses follow the network's features, not the Yellowback service.
  testWidgets('with post-quantum active and no Yellowback service the Falcon address is loaded, and YED is not listed', (tester) async {
    final h = Harness(withWallet: true);
    h.api.yellowbackPresent = false;
    await h.pump(tester);
    expect(h.state.yellowbackUsable, isFalse);
    expect(h.state.pqActive, isTrue);
    expect(h.state.receivePqFalcon?.address, fakePqFalcon);
    await openReceive(tester);
    expect(find.text(fakePqFalcon), findsOneWidget);
    expect(find.byKey(const Key('receive-row-yed')), findsNothing);
  });

  testWidgets('where post-quantum addresses are not active none is loaded or listed', (tester) async {
    final h = Harness(withWallet: true);
    h.api.networkFeaturesAnswer = mainnetFeatures;
    await h.pump(tester);
    expect(h.state.receivePqFalcon, isNull);
    expect(h.state.receivePqSlh, isNull);
    await openReceive(tester);
    expect(find.text(fakePqFalcon), findsNothing);
  });

  // P2.1 (D1, D2).
  testWidgets('mainnet: Private is the default and recommended; rows are Private and Legacy only', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.mainnet);
    h.api.networkFeaturesAnswer = mainnetFeatures;
    await h.pump(tester);
    await openReceive(tester);
    expect(rowOrder(tester), ['shielded', 'transparent']);
    expect(find.text(fakeZ), findsOneWidget);
    expect(find.descendant(of: find.byKey(const Key('receive-row-shielded')), matching: find.byKey(const Key('receive-recommended'))), findsOneWidget);
    expect(find.byKey(const Key('receive-recommended')), findsOneWidget);
    expect(find.byKey(const Key('sapling-no-deposit-note')), findsNothing);
    expect(find.byType(RatingDots), findsNothing);
    expect(find.byKey(const Key('pq-scheduled-note')), findsNothing);
  });

  // P2.2, P2.5 (D3 order, D4).
  testWidgets('fast testnet: Falcon is the default and recommended; the order is Falcon, SLH-DSA, Bonsai, Private, Legacy; a scheduled type is greyed with its height and cannot be chosen', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(536000);
    await h.pump(tester);
    await openReceive(tester);
    expect(rowOrder(tester), ['pqFalcon', 'pqSlh', 'pqBonsai', 'shielded', 'transparent']);
    expect(find.text(fakePqFalcon), findsOneWidget);
    expect(find.descendant(of: find.byKey(const Key('receive-row-pqFalcon')), matching: find.byKey(const Key('receive-recommended'))), findsOneWidget);
    expect(find.byKey(const Key('receive-recommended')), findsOneWidget);
    // Bonsai is scheduled: greyed, its height shown, no address, not selectable
    expect(find.descendant(of: find.byKey(const Key('receive-row-pqBonsai')), matching: find.text('from block 543210')), findsOneWidget);
    expect(find.byKey(const Key('bonsai-signatures-left')), findsNothing);
    await choose(tester, ReceiveKind.pqBonsai);
    expect(find.text(fakePqFalcon), findsOneWidget);
    expect(find.text(fakeBonsai), findsNothing);
    expect(h.state.settings.receiveKinds, isEmpty);
  });

  testWidgets('post-quantum scheduled: the default stays Private, the post-quantum rows are greyed below with the note', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(510000);
    await h.pump(tester);
    await openReceive(tester);
    expect(rowOrder(tester), ['shielded', 'transparent', 'pqFalcon', 'pqSlh', 'pqBonsai']);
    expect(find.text(fakeZ), findsOneWidget);
    expect(find.text('Post-quantum addresses from block 510400'), findsOneWidget);
    await choose(tester, ReceiveKind.pqFalcon);
    expect(find.text(fakeZ), findsOneWidget);
    expect(find.text(fakePqFalcon), findsNothing);
  });

  // P2.3 (D5).
  testWidgets('no-deposit active: the Private row is listed and selectable, shows its QR and the note with the height, and names Sapling-to-Sapling as accepted', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(536224);
    await h.pump(tester);
    await openReceive(tester);
    final note = find.descendant(of: find.byKey(const Key('receive-row-shielded')), matching: find.byKey(const Key('sapling-no-deposit-note')));
    expect(note, findsOneWidget);
    final text = tester.widget<Text>(note).data!;
    expect(text, contains('From block 536224'));
    expect(text, contains('Sapling-to-Sapling payments are still accepted'));
    expect(text, contains('Payments from public or post-quantum addresses are refused by the network.'));
    await choose(tester, ReceiveKind.shielded);
    expect(find.text(fakeZ), findsOneWidget);
    expect(find.byKey(const Key('qr-text')), findsOneWidget);
  });

  // P2.4 (D4).
  testWidgets('Bonsai active: third row, directly after Falcon and SLH-DSA, with its signatures left; the full budget for an unused key', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(543210);
    h.api.features = featuresOn;
    await h.pump(tester);
    await openReceive(tester);
    expect(rowOrder(tester).take(3), ['pqFalcon', 'pqSlh', 'pqBonsai']);
    expect(find.text('More'), findsNothing);
    // no key has signed: the full budget
    expect(find.descendant(of: find.byKey(const Key('receive-row-pqBonsai')), matching: find.text('2,097,152 of 2,097,152 signatures left')), findsOneWidget);
    expect(find.byKey(const Key('bonsai-low')), findsNothing);
    await choose(tester, ReceiveKind.pqBonsai);
    expect(find.text(fakeBonsai), findsOneWidget);
    expect(find.textContaining('Bonsai (test networks only)'), findsOneWidget);
    expect(find.byKey(const Key('shared-signature-note')), findsOneWidget);
  });

  testWidgets('Bonsai shows the signatures left of its key from bonsaiKeys(), and warns below 10 %', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(543210);
    h.api.features = featuresOn;
    h.api.bonsaiKeysAnswer = const [BonsaiKeyInfo(index: 0, address: fakeBonsai, signaturesUsed: 12, signaturesLeft: 2097140, signatureLimit: 2097152)];
    await h.pump(tester);
    await openReceive(tester);
    expect(find.text('2,097,140 of 2,097,152 signatures left'), findsOneWidget);
    expect(find.byKey(const Key('bonsai-low')), findsNothing);
    Navigator.of(tester.element(find.byKey(const Key('receive-picker')))).pop();
    await tester.pumpAndSettle();
    h.api.bonsaiKeysAnswer = const [BonsaiKeyInfo(index: 0, address: fakeBonsai, signaturesUsed: 1900000, signaturesLeft: 197152, signatureLimit: 2097152)];
    await openReceive(tester);
    expect(find.text('197,152 of 2,097,152 signatures left'), findsOneWidget);
    expect(find.byKey(const Key('bonsai-low')), findsOneWidget);
  });

  testWidgets('mainnet lists no Bonsai even if the features say it is active', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.mainnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(543210);
    h.api.features = featuresOn;
    await h.pump(tester);
    await openReceive(tester);
    expect(find.byKey(const Key('receive-row-pqBonsai')), findsNothing);
    expect(find.text(fakeBonsai), findsNothing);
  });

  // P2.6.
  testWidgets('the chosen type persists per network across reopen; the recommended badge does not move', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(536000);
    await h.pump(tester);
    await openReceive(tester);
    await choose(tester, ReceiveKind.pqSlh);
    expect(find.text(fakePqSlh), findsOneWidget);
    expect(WalletSettings.decode((await h.secrets.read('settings'))!).receiveKinds, {'testnet': 'pqSlh'});
    Navigator.of(tester.element(find.byKey(const Key('receive-picker')))).pop();
    await tester.pumpAndSettle();
    await openReceive(tester);
    expect(find.text(fakePqSlh), findsOneWidget);
    expect(find.text(fakePqFalcon), findsNothing);
    expect(find.descendant(of: find.byKey(const Key('receive-row-pqFalcon')), matching: find.byKey(const Key('receive-recommended'))), findsOneWidget);
    // another network has its own choice: none yet, so its default
    await h.state.saveSettings(h.state.settings.copyWith(network: NetworkId.regtest));
    await tester.pumpAndSettle();
    expect(find.text(fakePqFalcon), findsOneWidget);
    expect(find.text(fakePqSlh), findsNothing);
  });

  // The ratings: one table (lib/address_types.dart), pinned here with the published sizes
  // (ycash-pq-paperwallet docs/address-schemes.md; ycashd doc/pqready.md).
  testWidgets('each post-quantum row shows the ratings and sentence of the one table', (tester) async {
    final falcon = addressTypeOf(ReceiveKind.pqFalcon);
    final slh = addressTypeOf(ReceiveKind.pqSlh);
    final bonsai = addressTypeOf(ReceiveKind.pqBonsai);
    expect([falcon.signatureBytes, falcon.publicKeyBytes, falcon.signatureBudget], [666, 897, null]);
    expect([slh.signatureBytes, slh.publicKeyBytes, slh.signatureBudget], [7856, 32, null]);
    expect([bonsai.signatureBytes, bonsai.publicKeyBytes, bonsai.signatureBudget], [7812, 40, 2097152]);
    List<int> r(AddressType t) => [t.rating!.lowFees, t.rating!.security, t.rating!.keyCare];
    expect(r(falcon), [3, 2, 2]);
    expect(r(slh), [1, 3, 3]);
    expect(r(bonsai), [1, 2, 1]);
    // the size rating follows the bytes one spend carries: Bonsai is rated as SLH-DSA, never between
    int spend(AddressType t) => t.signatureBytes! + t.publicKeyBytes!;
    expect([spend(falcon), spend(slh), spend(bonsai)], [1563, 7888, 7852]);
    expect(bonsai.rating!.lowFees, slh.rating!.lowFees);
    expect(bonsai.sentence, contains('As large to spend as SLH-DSA'));
    expect(bonsai.sentence, contains('budget of about 2 million signatures'));
    expect(bonsai.sentence, contains('counter in this wallet'));
    expect(bonsai.sentence, contains('never copy the wallet to a second device'));
    expect(falcon.sentence, contains('fresh randomness'));
    // only the single-key post-quantum types are rated
    expect([for (final t in addressTypes) if (t.rating != null) t.kind], [ReceiveKind.pqFalcon, ReceiveKind.pqSlh, ReceiveKind.pqBonsai]);

    final h = Harness(withWallet: true, network: NetworkId.testnet);
    h.api.networkFeaturesAnswer = fastTestnetFeatures(543210);
    h.api.features = featuresOn;
    await h.pump(tester);
    await openReceive(tester);
    for (final t in [falcon, slh, bonsai]) {
      expect([dots(tester, t.kind, 'fees'), dots(tester, t.kind, 'security'), dots(tester, t.kind, 'keycare')], r(t), reason: t.name);
      final row = find.byKey(Key('receive-row-${t.kind.name}'));
      expect(find.descendant(of: row, matching: find.text(t.sentence!)), findsOneWidget);
      expect(find.descendant(of: row, matching: find.text(t.line)), findsOneWidget);
      expect(find.descendant(of: row, matching: find.byWidgetPredicate((w) => w is Semantics && w.properties.label == '$ratingFeesLabel: ${t.rating!.lowFees} of 3')), findsOneWidget);
    }
    expect(find.byType(RatingDots), findsNWidgets(9));
  });
}
