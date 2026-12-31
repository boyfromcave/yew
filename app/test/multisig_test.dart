// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// beta7 CL-15: shared addresses and Bonsai on the phone, against the fake core.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/screens/multisig/multisig_screen.dart';
import 'package:yew_app/screens/multisig/payment_screen.dart';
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

/// Words a non-expert never sees on the shared-address screens.
void expectPlainWords(WidgetTester tester) {
  final banned = RegExp(r'multisig|co-?sign|PSBT|k of n|policy|FN-DSA|Falcon', caseSensitive: false);
  for (final w in tester.widgetList<Text>(find.byType(Text))) {
    final text = w.data ?? w.textSpan?.toPlainText() ?? '';
    // the test addresses spell "Cosigner"
    final words = text.replaceAll(RegExp(r'\b[rst]q[fk]\w+(…\w+)?'), '');
    expect(banned.hasMatch(words), isFalse, reason: text);
  }
}

String? statusOf(WidgetTester tester) => tester.widget<Text>(find.byKey(const Key('ms-status'))).data;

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
    // no shared address yet: the steps are open, in plain words
    expect(find.byKey(const Key('ms-how')), findsOneWidget);
    for (final step in sharedSteps) {
      expect(find.text(step), findsOneWidget);
    }
    expect(find.text(sharedNoServer), findsOneWidget);
    expectPlainWords(tester);
    await scroll(tester, const Key('ms-my-key'));
    await tester.tap(find.byKey(const Key('ms-my-key')));
    await tester.pumpAndSettle();
    expect(find.text(fakeCosigner), findsOneWidget);
    expect(find.text(myKeyNote), findsOneWidget);
    expectPlainWords(tester);
    await scroll(tester, const Key('ms-create'));
    await tester.tap(find.byKey(const Key('ms-create')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-need-keys')), findsOneWidget);
    await tester.tap(find.byKey(const Key('ms-add-my-key')));
    await tester.pumpAndSettle();
    expect(find.text('My key code'), findsOneWidget);
    // the code shown before and the code added are the same key
    expect(h.api.calls.where((c) => c == 'multisig.myKey').length, 2);
    expect(h.api.calls, isNot(contains('multisig.newKey')));
    expect(find.byKey(const Key('ms-add-my-key')), findsNothing);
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
    expectPlainWords(tester);
    await scroll(tester, const Key('ms-create-confirm'));
    await tester.tap(find.byKey(const Key('ms-create-confirm')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('multisig.create 2 3'));
    // the account screen: no address before the file is saved
    expect(find.text('Shared address (2 of 3)'), findsWidgets);
    expect(find.byKey(const Key('ms-save-first')), findsOneWidget);
    expect(find.text('Save the account file. Your recovery phrase alone cannot restore this address.'), findsOneWidget);
    expect(find.byKey(const Key('ms-send-file')), findsOneWidget);
    expect(find.byKey(const Key('ms-role')), findsOneWidget);
    expect(find.text(fakeMultisig), findsNothing);
    expect(find.byKey(const Key('ms-new-payment')), findsNothing);
    expectPlainWords(tester);
    // the check code, and nothing to save until the three checks are ticked
    expect(find.text(fakeCheckCode), findsOneWidget);
    expect(find.text('2. rqfCosigne…v6y8vy'), findsOneWidget);
    expect(find.textContaining('· yours'), findsOneWidget);
    expect((tester.widget(find.byKey(const Key('ms-key-row-0'))) as Text).data, endsWith('· yours'));
    await scroll(tester, const Key('ms-save'));
    await tester.tap(find.byKey(const Key('ms-save')));
    await tester.pumpAndSettle();
    expect(h.api.calls, isNot(contains('multisig.saved')));
    for (final k in ['ms-ok-code', 'ms-ok-count', 'ms-ok-needed']) {
      expect(tester.widget<FilledButton>(find.byKey(const Key('ms-save'))).onPressed, isNull);
      await scroll(tester, Key(k));
      await tester.tap(find.byKey(Key(k)));
      await tester.pumpAndSettle();
    }
    expect(find.text('We are 3 people, one key each. This address has 3 keys.'), findsOneWidget);
    expect(find.text('We agreed that 2 of us must sign a payment.'), findsOneWidget);
    await scroll(tester, const Key('ms-save'));
    await tester.tap(find.byKey(const Key('ms-save')));
    await tester.pumpAndSettle();
    expect(h.api.calls, containsAllInOrder(['multisig.export', 'multisig.saved']));
    expect(find.text(fakeCheckCode), findsOneWidget);
    expect(find.byKey(const Key('ms-test-first')), findsNothing);
    expect(clip, 'multisig account file ${'ab' * 32}');
    expect(find.text(fakeMultisig), findsOneWidget);
    await scroll(tester, const Key('ms-new-payment'));
    expect(find.byKey(const Key('ms-new-payment')), findsOneWidget);
    expect(find.byKey(const Key('ms-open-payment')), findsOneWidget);
    expect(find.text('2 of the 3 must sign, one after the other. The last one sends.'), findsOneWidget);
    expectPlainWords(tester);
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

  testWidgets('start a payment: recipient, amount, expiry; then sign, then pass it on', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    await h.pump(tester);
    await openAccount(tester);
    await scroll(tester, const Key('ms-new-payment'));
    await tester.tap(find.byKey(const Key('ms-new-payment')));
    await tester.pumpAndSettle();
    expect(find.text('You start and sign. Then 1 more key holder signs and sends it.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('ms-to')), fakeS);
    await tester.enterText(find.byKey(const Key('ms-amount')), '1');
    await tester.tap(find.byKey(const Key('ms-more')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-expiry')), '3');
    await tester.tap(find.byKey(const Key('ms-build')));
    await tester.pumpAndSettle();
    expect(find.text('The expiry must be 4 to 34,560 blocks.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('ms-expiry')), '2000');
    await tester.tap(find.byKey(const Key('ms-build')));
    await tester.pumpAndSettle();
    expect(h.api.calls, contains('multisig.new $fakeS 100000000 2000'));
    // compared with the chain at once, then the one next step
    expect(h.api.calls, contains('multisig.describe'));
    expect(find.byKey(const Key('ms-unchecked')), findsNothing);
    expect(statusOf(tester), '0 of 2 signed. Your turn: read the payment above, then tap Sign.');
    expect(find.byKey(const Key('ms-who')), findsOneWidget);
    expect(find.byKey(const Key('ms-send')), findsNothing);
    expect(find.byKey(const Key('ms-copy-payment')), findsNothing);
    expectPlainWords(tester);
    await scroll(tester, const Key('ms-sign'));
    await tester.tap(find.byKey(const Key('ms-sign')));
    await tester.pumpAndSettle();
    expect(statusOf(tester), '1 of 2 signed, 1 more needed. Copy the payment and send it to a key holder who has not signed yet.');
    expect(find.byKey(const Key('ms-sign')), findsNothing);
    expect(find.textContaining('· signed'), findsOneWidget);
    expect(find.textContaining('· not yet'), findsNWidgets(2));
    await scroll(tester, const Key('ms-copy-payment'));
    await tester.tap(find.byKey(const Key('ms-copy-payment')));
    await tester.pumpAndSettle();
    expect(clip, 'YPMT-payment-file-1');
    expectPlainWords(tester);
  });

  testWidgets('a payment that cannot be checked offers only Check again', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    h.api.msErrors['describe'] = const YewError(kind: ErrorKind.refused, message: 'The coins of this file could not be compared with the chain. Nothing was signed; try again when the server answers.');
    await h.pump(tester);
    await openAccount(tester);
    await scroll(tester, const Key('ms-new-payment'));
    await tester.tap(find.byKey(const Key('ms-new-payment')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-to')), fakeS);
    await tester.enterText(find.byKey(const Key('ms-amount')), '1');
    await tester.tap(find.byKey(const Key('ms-build')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-unchecked')), findsOneWidget);
    expect(find.byKey(const Key('ms-sign')), findsNothing);
    expect(statusOf(tester), startsWith('This payment could not be checked'));
    h.api.msErrors.remove('describe');
    await scroll(tester, const Key('ms-check'));
    await tester.tap(find.byKey(const Key('ms-check')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-sign')), findsOneWidget);
  });

  testWidgets('a payment someone sent: shown as the core computed it, signed, then ready and sent by the last signer', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    h.api.msSignatures = 1;
    await h.pump(tester);
    await openAccount(tester);
    await scroll(tester, const Key('ms-open-payment'));
    await tester.tap(find.byKey(const Key('ms-open-payment')));
    await tester.pumpAndSettle();
    expectPlainWords(tester);
    await tester.enterText(find.byKey(const Key('ms-file')), 'YPMT-payment-file-1');
    await tester.tap(find.byKey(const Key('ms-show')));
    await tester.pumpAndSettle();
    expect(h.api.calls, isNot(contains('multisig.combine')));
    expect(find.textContaining('1.00000000 YEC to'), findsOneWidget);
    expect(find.text('Change'), findsOneWidget);
    expect(find.text('block 1636'), findsOneWidget);
    expect(statusOf(tester), '1 of 2 signed. Your turn: read the payment above, then tap Sign.');
    await scroll(tester, const Key('ms-sign'));
    await tester.tap(find.byKey(const Key('ms-sign')));
    await tester.pumpAndSettle();
    expect(statusOf(tester), '2 of 2 signed. Ready: tap Send.');
    expect(find.byKey(const Key('ms-sign')), findsNothing);
    await scroll(tester, const Key('ms-send'));
    await tester.tap(find.byKey(const Key('ms-send')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-sent')), findsOneWidget);
    expect(statusOf(tester), 'Sent. Nothing more to do.');
    expect(find.byKey(const Key('ms-send')), findsNothing);
    expectPlainWords(tester);
  });

  testWidgets('copies signed apart are put together when opened; 2 of 2 is ready to send', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    await h.pump(tester);
    await openAccount(tester);
    await scroll(tester, const Key('ms-open-payment'));
    await tester.tap(find.byKey(const Key('ms-open-payment')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('ms-show')));
    await tester.pumpAndSettle();
    expect(find.text('Paste the payment first.'), findsOneWidget);
    await tester.tap(find.byKey(const Key('ms-add-file')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-file')), 'YPMT-payment-file-1');
    await tester.enterText(find.byKey(const Key('ms-file-1')), 'YPMT-payment-file-1b');
    await scroll(tester, const Key('ms-show'));
    await tester.tap(find.byKey(const Key('ms-show')));
    await tester.pumpAndSettle();
    expect(h.api.calls, containsAllInOrder(['multisig.combine', 'multisig.describe']));
    expect(statusOf(tester), '2 of 2 signed. Ready: tap Send.');
    await scroll(tester, const Key('ms-send'));
    await tester.tap(find.byKey(const Key('ms-send')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('ms-sent')), findsOneWidget);
  });

  testWidgets('view only: the balance, no payment to start, nothing to sign', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    h.api.msAccounts = [
      MultisigAccountInfo(
        id: 'ab' * 32,
        address: fakeMultisig,
        saved: true,
        k: 2,
        n: 3,
        label: 'Club',
        keyAddresses: const [fakeCosigner, fakeCosigner2, fakePqFalcon],
        ownKey: null,
        ownPlace: null,
        checkCode: fakeCheckCode,
        balanceZat: 300000000,
        lockedZat: 0,
        coins: 2,
      ),
    ];
    h.api.msSignatures = 1;
    await h.pump(tester);
    await openAccount(tester);
    expect(find.text('Club'), findsOneWidget);
    expect(find.text('3.00000000 YEC'), findsOneWidget);
    expect(find.text('View only: this wallet has no key here and cannot sign.'), findsOneWidget);
    await scroll(tester, const Key('ms-open-payment'));
    expect(find.byKey(const Key('ms-new-payment')), findsNothing);
    await tester.tap(find.byKey(const Key('ms-open-payment')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-file')), 'YPMT-payment-file-1');
    await tester.tap(find.byKey(const Key('ms-show')));
    await tester.pumpAndSettle();
    expect(statusOf(tester), '1 of 2 signed, 1 more needed. This wallet is view only: send the payment to a key holder to sign.');
    expect(find.byKey(const Key('ms-sign')), findsNothing);
    expect(h.api.calls, isNot(contains('multisig.sign')));
  });

  test('the next step of a payment, by its state', () {
    final api = FakeWalletApi();
    PaymentStep step(MultisigDraftInfo d, {bool signedHere = false, bool viewOnly = false, bool sent = false}) =>
        paymentStep(d, signedHere: signedHere, viewOnly: viewOnly, sent: sent);
    expect(step(api.draft(checked: false)), PaymentStep.check);
    expect(step(api.draft(signed: 2, checked: false)), PaymentStep.check);
    expect(step(api.draft()), PaymentStep.sign);
    expect(step(api.draft(signed: 1), signedHere: true), PaymentStep.passOn);
    expect(step(api.draft(signed: 1), viewOnly: true), PaymentStep.askHolder);
    expect(step(api.draft(signed: 2)), PaymentStep.send);
    expect(step(api.draft(signed: 2), viewOnly: true), PaymentStep.send);
    expect(step(api.draft(signed: 2), sent: true), PaymentStep.done);
  });

  testWidgets('every refusal of the core is shown with its fixed text from docs/address-types.md', (tester) async {
    final table = refusalTable();
    expect(table.length, greaterThan(20));
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    await h.pump(tester);
    await openAccount(tester);
    await scroll(tester, const Key('ms-open-payment'));
    await tester.tap(find.byKey(const Key('ms-open-payment')));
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

  testWidgets('a payment with a changed amount is refused before anything can be signed', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.api.multisigFileSaved(id: 'ab' * 32);
    h.api.msErrors['describe'] = const YewError(kind: ErrorKind.refused, message: 'A coin in this file is not what the chain says. Do not sign it.');
    await h.pump(tester);
    await openAccount(tester);
    await scroll(tester, const Key('ms-open-payment'));
    await tester.tap(find.byKey(const Key('ms-open-payment')));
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
    // told what it means; no tick on this screen turns a key holder into a watcher
    expect(find.text(noKeyHelp), findsOneWidget);
    expect(find.byKey(const Key('ms-watch-only')), findsNothing);
    expect(find.byType(Checkbox), findsNothing);
  });

  testWidgets('watching an address is a way of its own; joining asks as a key holder', (tester) async {
    final h = Harness(withWallet: true);
    h.api.features = featuresOn;
    await h.pump(tester);
    await openShared(tester);
    await scroll(tester, const Key('ms-join'));
    await tester.tap(find.byKey(const Key('ms-join')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('ms-join-file')), '{"policy":"x"}');
    await tester.tap(find.byKey(const Key('ms-join-confirm')));
    await tester.pumpAndSettle();
    expect(h.api.calls.last, 'multisig.join holder');
    // joined: the same check before use as for the one who set it up
    expect(find.text(fakeCheckCode), findsOneWidget);
    expect(tester.widget<FilledButton>(find.byKey(const Key('ms-save'))).onPressed, isNull);
    Navigator.of(tester.element(find.byKey(const Key('ms-code')))).pop();
    await tester.pumpAndSettle();
    await scroll(tester, const Key('ms-watch'));
    await tester.tap(find.byKey(const Key('ms-watch')));
    await tester.pumpAndSettle();
    expect(find.text('Watch a shared address'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('ms-join-file')), '{"policy":"x"}');
    await tester.tap(find.byKey(const Key('ms-join-confirm')));
    await tester.pumpAndSettle();
    expect(h.api.calls.last, 'multisig.join view');
    expectPlainWords(tester);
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
