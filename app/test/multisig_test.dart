// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// beta7 CL-15: shared addresses and Bonsai on the phone, against the fake core.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/state/secrets.dart';

import 'fake_wallet_api.dart';

/// The message table of docs/address-types.md §7: (refusal, text shown).
List<(String, String)> refusalTable() {
  final doc = File('../docs/address-types.md').readAsStringSync();
  final sec = doc.substring(doc.indexOf('## 7. Shared addresses and Bonsai'));
  final rows = <(String, String)>[];
  for (final l in sec.split('\n')) {
    final m = RegExp(r'^\| `([^`]+)` \| (.+) \|$').firstMatch(l);
    if (m != null) rows.add((m.group(1)!, m.group(2)!));
  }
  return rows;
}

Future<void> openShared(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('shared-addresses')));
  await tester.pumpAndSettle();
}

Future<void> openAccount(WidgetTester tester) async {
  await openShared(tester);
  await tester.tap(find.byKey(Key('ms-account-${'ab' * 32}')));
  await tester.pumpAndSettle();
}

Future<void> scroll(WidgetTester tester, Key key) async {
  await tester.ensureVisible(find.byKey(key));
  await tester.pumpAndSettle();
}

void main() {
  // the clipboard of the test platform: copy and paste of account and payment files
  String? clip;
  setUp(() {
    TestWidgetsFlutterBinding.ensureInitialized().defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') clip = (call.arguments as Map)['text'] as String?;
      if (call.method == 'Clipboard.getData') return {'text': clip};
      return null;
    });
  });

  testWidgets('no shared-address or Bonsai entry while neither is in use and no account exists', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    expect(find.byKey(const Key('shared-addresses')), findsNothing);
    expect(find.byKey(const Key('bonsai-keys')), findsNothing);
    expect(find.byKey(const Key('yec-pq-multisig')), findsNothing);
  });

  testWidgets('create: own key and a scanned or typed key, k of n, the address only after the account file is saved', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.pump(tester);
    await openShared(tester);
    await tester.tap(find.byKey(const Key('ms-my-key')));
    await tester.pumpAndSettle();
    expect(find.text(fakeCosigner), findsOneWidget);
    await tester.tap(find.byKey(const Key('ms-create')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('ms-add-my-key')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-key-entry')), fakeCosigner2);
    await tester.tap(find.byKey(const Key('ms-key-add')));
    await tester.pumpAndSettle();
    // a duplicate is refused before the core is asked
    await tester.enterText(find.byKey(const Key('ms-key-entry')), fakeCosigner2);
    await tester.tap(find.byKey(const Key('ms-key-add')));
    await tester.pumpAndSettle();
    expect(find.text('The same key is listed twice.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('ms-key-entry')), fakePqFalcon);
    await tester.tap(find.byKey(const Key('ms-key-add')));
    await tester.pumpAndSettle();
    expect(find.text('2 of the 3 key holders must sign'), findsOneWidget);
    await tester.tap(find.byKey(const Key('ms-create-confirm')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('multisig.create 2 3'));
    // the account screen: no address before the file is saved
    expect(find.text('Shared address (2 of 3)'), findsWidgets);
    expect(find.byKey(const Key('ms-save-first')), findsOneWidget);
    expect(find.text('Save the account file. Your recovery phrase alone cannot restore this address.'), findsOneWidget);
    expect(find.text(fakeMultisig), findsNothing);
    expect(find.byKey(const Key('ms-new-payment')), findsNothing);
    await tester.tap(find.byKey(const Key('ms-save')));
    await tester.pumpAndSettle();
    expect(h.api.calls, containsAllInOrder(['multisig.export', 'multisig.saved']));
    expect(clip, 'multisig account file ${'ab' * 32}');
    expect(find.text(fakeMultisig), findsOneWidget);
    expect(find.byKey(const Key('ms-new-payment')), findsOneWidget);
  });

  testWidgets('an account exists: its entry and its post-quantum balance show also when multisig is not in use', (tester) async {
    final h = Harness(withWallet: true);
    await h.api.multisigFileSaved(id: 'ab' * 32);
    h.api.balancesAnswer = Balances(
      yecZat: 150000000,
      yecReservedZat: 105000,
      yecPendingZat: 0,
      yedCents: 0,
      yedPendingCents: 0,
      heldCount: 0,
      syncHeight: 484,
      yedSendMinZat: 21000,
      yecShieldedZat: 0,
      yecShieldedSpendableZat: 0,
      yecShieldedPendingZat: 0,
      shieldedScannedHeight: 0,
      shieldedSendable: false,
      yecPqZat: 0,
      yecPqSlhZat: 0,
      yecPqFalconZat: 0,
      yecStagedForMintZat: 0,
      yecPqBonsaiZat: 0,
      yecMultisigZat: 300000000,
      yecPqTotalZat: 300000000,
      pqCoins: const [],
    );
    await h.pump(tester);
    expect(find.byKey(const Key('shared-addresses')), findsOneWidget);
    expect((tester.widget(find.byKey(const Key('place-shared-amount'))) as Text).data, '3.00000000 YEC');
    await tester.tap(find.byKey(const Key('place-shared')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('yec-pq-multisig')), findsOneWidget);
    Navigator.of(tester.element(find.byKey(const Key('yec-pq-multisig')))).pop();
    await tester.pumpAndSettle();
    await openShared(tester);
    expect(find.byKey(const Key('ms-not-active')), findsOneWidget);
    expect(find.byKey(const Key('ms-create')), findsNothing);
  });

  testWidgets('new payment: recipient, amount, expiry; the file to copy', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    await h.pump(tester);
    await openAccount(tester);
    await tester.tap(find.byKey(const Key('ms-new-payment')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-to')), fakeS);
    await tester.enterText(find.byKey(const Key('ms-amount')), '1');
    await tester.enterText(find.byKey(const Key('ms-expiry')), '3');
    await tester.tap(find.byKey(const Key('ms-build')));
    await tester.pumpAndSettle();
    expect(find.text('The expiry must be 4 to 34,560 blocks.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('ms-expiry')), '2000');
    await tester.tap(find.byKey(const Key('ms-build')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('multisig.new $fakeS 100000000 2000'));
    expect(find.byKey(const Key('ms-unchecked')), findsOneWidget);
    expect(find.byKey(const Key('ms-copy-payment')), findsOneWidget);
  });

  testWidgets('co-sign: shown as the core computed it, then signed; combine shows 2 of 2 and sends', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    await h.pump(tester);
    await openAccount(tester);
    await tester.tap(find.byKey(const Key('ms-cosign')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-file')), 'YPMT-payment-file-0');
    await tester.tap(find.byKey(const Key('ms-show')));
    await tester.pumpAndSettle();
    expect(find.textContaining('1.00000000 YEC to'), findsOneWidget);
    expect(find.text('Change'), findsOneWidget);
    expect(find.text('block 1636'), findsOneWidget);
    await scroll(tester, const Key('ms-sign'));
    await tester.tap(find.byKey(const Key('ms-sign')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-signed-note')), findsOneWidget);
    expect(find.text('1 of 2'), findsOneWidget);
    Navigator.of(tester.element(find.byKey(const Key('ms-file')))).pop();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('ms-combine')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-file-0')), 'YPMT-payment-file-1');
    await tester.enterText(find.byKey(const Key('ms-file-1')), 'YPMT-payment-file-1b');
    await tester.tap(find.byKey(const Key('ms-combine-confirm')));
    await tester.pumpAndSettle();
    expect(find.text('2 of 2 signed'), findsOneWidget);
    await scroll(tester, const Key('ms-send'));
    await tester.tap(find.byKey(const Key('ms-send')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-sent')), findsOneWidget);
  });

  testWidgets('every refusal of the core is shown with its fixed text from docs/address-types.md', (tester) async {
    final table = refusalTable();
    expect(table.length, greaterThan(20));
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    await h.pump(tester);
    await openAccount(tester);
    await tester.tap(find.byKey(const Key('ms-cosign')));
    await tester.pumpAndSettle();
    for (final (code, text) in table) {
      h.api.msErrors['describe'] = YewError(kind: ErrorKind.refused, message: text);
      await tester.enterText(find.byKey(const Key('ms-file')), 'file for $code');
      await tester.tap(find.byKey(const Key('ms-show')));
      await tester.pumpAndSettle();
      expect(find.text(text), findsOneWidget, reason: code);
      // nothing to sign after a refusal
      expect(find.byKey(const Key('ms-sign')), findsNothing, reason: code);
    }
  });

  testWidgets('a co-sign with a changed amount is refused before anything can be signed', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    h.api.msErrors['describe'] = const YewError(kind: ErrorKind.refused, message: 'A coin in this file is not what the chain says. Do not sign it.');
    await h.pump(tester);
    await openAccount(tester);
    await tester.tap(find.byKey(const Key('ms-cosign')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-file')), 'YPMT-changed');
    await tester.tap(find.byKey(const Key('ms-show')));
    await tester.pumpAndSettle();
    expect(find.text('A coin in this file is not what the chain says. Do not sign it.'), findsOneWidget);
    expect(find.byKey(const Key('ms-sign')), findsNothing);
    expect(h.api.calls, isNot(contains('multisig.sign')));
  });

  testWidgets('join refuses a file without an own key with its fixed text', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    h.api.msErrors['join'] = const YewError(kind: ErrorKind.refused, message: 'This wallet holds none of the keys of this shared address.');
    await h.pump(tester);
    await openShared(tester);
    await tester.tap(find.byKey(const Key('ms-join')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-join-file')), '{"policy":"x"}');
    await tester.tap(find.byKey(const Key('ms-join-confirm')));
    await tester.pumpAndSettle();
    expect(find.text('This wallet holds none of the keys of this shared address.'), findsOneWidget);
  });

  testWidgets('Bonsai: the receive tab and the signature count on a test network where it is in use', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    h.api.bonsaiKeysAnswer = const [BonsaiKeyInfo(index: 0, address: fakeBonsai, signaturesUsed: 12, signaturesLeft: 2097140, signatureLimit: 2097152)];
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('balance-details')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('bonsai-keys')), findsOneWidget);
    await tester.tap(find.byKey(const Key('bonsai-keys')));
    await tester.pumpAndSettle();
    expect(find.text('2097140 of 2097152 signatures left · 12 used'), findsOneWidget);
    Navigator.of(tester.element(find.byKey(const Key('bonsai-key-0')))).pop();
    await tester.pumpAndSettle();
    Navigator.of(tester.element(find.byKey(const Key('bonsai-keys')))).pop();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('receive')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('receive-row-pqBonsai')));
    await tester.tap(find.byKey(const Key('receive-row-pqBonsai')));
    await tester.pumpAndSettle();
    expect(find.text(fakeBonsai), findsOneWidget);
    expect(find.textContaining('Bonsai (test networks only)'), findsOneWidget);
  });

  testWidgets('Bonsai is not offered before its height', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('receive')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('receive-row-pqBonsai')), findsNothing);
  });

  testWidgets('mainnet offers no Bonsai, whatever the feature state says', (tester) async {
    final h = Harness(withWallet: true);
    h.secrets.write('settings', const WalletSettings(server: '127.0.0.1:9267', plain: true, network: NetworkId.mainnet, trustAccepted: true).encode());
    h.api.features = featuresOn;
    h.api.bonsaiKeysAnswer = const [BonsaiKeyInfo(index: 0, address: fakeBonsai, signaturesUsed: 1, signaturesLeft: 1, signatureLimit: 2)];
    await h.pump(tester);
    expect(find.byKey(const Key('bonsai-keys')), findsNothing);
    await tester.tap(find.byKey(const Key('receive')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('receive-row-pqBonsai')), findsNothing);
    expect(find.text(fakeBonsai), findsNothing);
  });
}
