// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/state/secrets.dart';

import 'fake_wallet_api.dart';

void main() {
  testWidgets('the lock icon on Home locks at once and the lock screen waits for a tap', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    expect(h.state.unlocked, isTrue);
    await tester.tap(find.byKey(const Key('lock-now')));
    await tester.pumpAndSettle();
    expect(h.state.unlocked, isFalse);
    expect(h.state.explicitLock, isTrue);
    expect(h.api.calls, contains('lock'));
    expect(find.text('Locked'), findsOneWidget);
    expect(h.state.unlocked, isFalse);
  });

  testWidgets('auto-lock: back within the grace period stays open; past it the wallet locks', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    expect(h.state.settings.autoLockSeconds, 60);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump(const Duration(seconds: 30));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(h.state.unlocked, isTrue);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump(const Duration(seconds: 61));
    expect(h.state.unlocked, isFalse);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.text('Locked'), findsOneWidget);
    expect(h.state.explicitLock, isTrue);
    expect(h.state.unlocked, isFalse);
  });

  testWidgets('auto-lock set to Immediately in Settings locks on leaving the foreground', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(find.byKey(const Key('auto-lock')), 100);
    await tester.tap(find.byKey(const Key('auto-lock')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('auto-lock-0')));
    await tester.pumpAndSettle();
    expect(h.state.settings.autoLockSeconds, 0);
    expect(find.textContaining('Immediately'), findsOneWidget);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump();
    expect(h.state.unlocked, isFalse);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
  });

  testWidgets('switching network opens a second wallet from the same seed, keeps the first, and Home shows the badge', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.mainnet);
    await h.pump(tester);
    expect(find.byKey(const Key('network-badge')), findsNothing);
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-switch')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-testnet')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('switch-server')), 'testnet.example.org:443');
    await tester.tap(find.byKey(const Key('switch-go')));
    await tester.pumpAndSettle();
    // the same seed, the server's tip as birthday, the testnet database
    expect(h.api.calls, contains('create words=true birthday=484 testnet testnet.example.org:443 plain=false'));
    expect(h.state.settings.network, NetworkId.testnet);
    expect(h.state.settings.profiles['mainnet']!.server, '127.0.0.1:9267');
    expect(await h.secrets.read('seed'), fakeWords);
    expect(find.byKey(const Key('network-badge')), findsOneWidget);
    expect(find.text('Testnet'), findsOneWidget);

    // back: the mainnet wallet reopens with its own server, nothing created
    h.api.calls.clear();
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-switch')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-mainnet')));
    await tester.pumpAndSettle();
    expect(h.api.calls.where((c) => c.startsWith('create')), isEmpty);
    expect(h.api.calls, contains('unlock'));
    expect(h.state.settings.network, NetworkId.mainnet);
    expect(h.state.settings.server, '127.0.0.1:9267');
    expect(h.state.settings.profiles['testnet']!.server, 'testnet.example.org:443');
    expect(h.state.settings.profiles['testnet']!.birthday, 484);
    expect(find.byKey(const Key('network-badge')), findsNothing);
  });

  testWidgets('auto-lock from a pushed screen and from an open dialog leaves only the lock screen', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('seed-backup')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('lock')), findsNothing); // the seed backup screen is on top
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump(const Duration(seconds: 61));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.text('Locked'), findsOneWidget);
    expect(find.byType(BackButton), findsNothing);
    expect(find.text('Settings'), findsNothing);

    await tester.tap(find.byKey(const Key('unlock')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(find.byKey(const Key('auto-lock')), 100);
    await tester.tap(find.byKey(const Key('auto-lock')));
    await tester.pumpAndSettle();
    expect(find.byType(SimpleDialog), findsOneWidget);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump(const Duration(seconds: 61));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.byType(SimpleDialog), findsNothing);
    expect(find.text('Settings'), findsNothing);
    expect(find.text('Locked'), findsOneWidget);
  });

  testWidgets('switching to a network opened before shows progress; a failed first switch reopens and syncs the previous wallet', (tester) async {
    final h = Harness(withWallet: true, network: NetworkId.mainnet);
    await h.state.saveSettings(h.state.settings.copyWith(profiles: {'testnet': const NetworkProfile(server: 't:443', birthday: 5)}));
    await h.pump(tester);
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-switch')));
    await tester.pumpAndSettle();
    h.api.unlockGate = Completer<void>();
    await tester.tap(find.byKey(const Key('network-testnet')));
    await tester.pump();
    expect(find.text('Switching to Testnet…'), findsOneWidget);
    h.api.unlockGate!.complete();
    h.api.unlockGate = null;
    await tester.pumpAndSettle();
    expect(h.state.settings.network, NetworkId.testnet);

    // a first switch to regtest fails: testnet reopens and syncs again
    h.api.calls.clear();
    h.api.createError = Exception('server refused');
    await tester.tap(find.byKey(const Key('settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-switch')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('network-regtest')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('switch-server')), 'r:9067');
    await tester.enterText(find.byKey(const Key('switch-birthday')), '1');
    await tester.tap(find.byKey(const Key('switch-go')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('switch-error')), findsOneWidget);
    expect(h.state.settings.network, NetworkId.testnet);
    expect(h.state.unlocked, isTrue);
    expect(h.api.calls, contains('unlock'));
    expect(h.api.calls, contains('sync'));
  });

  testWidgets('a screen pushed while the lock is pending is closed too', (tester) async {
    final h = Harness(withWallet: true);
    await h.pump(tester);
    h.api.lockGate = Completer<void>();
    final done = h.state.lockAndReset();
    expect(h.state.explicitLock, isTrue);
    h.state.navigatorKey.currentState!.push(MaterialPageRoute<void>(builder: (_) => const Scaffold(body: Text('late screen'))));
    await tester.pumpAndSettle();
    expect(find.text('late screen'), findsOneWidget);
    h.api.lockGate!.complete();
    await done;
    await tester.pumpAndSettle();
    expect(find.text('late screen'), findsNothing);
    expect(find.text('Locked'), findsOneWidget);
  });

  test('settings written before profiles existed still decode, and profiles round-trip', () {
    const old = '{"server":"a:443","plain":false,"caPem":"","network":"mainnet","birthday":7,"trustAccepted":true,"biometrics":false,"paramsUrl":"","receiveKinds":{}}';
    final s = WalletSettings.decode(old);
    expect(s.server, 'a:443');
    expect(s.birthday, 7);
    expect(s.profiles, isEmpty);
    expect(s.autoLockSeconds, WalletSettings.defaultAutoLockSeconds);
    final t = s.switchedTo(NetworkId.testnet, const NetworkProfile(server: 't:443', birthday: 9));
    final back = WalletSettings.decode(t.encode());
    expect(back.network, NetworkId.testnet);
    expect(back.server, 't:443');
    expect(back.birthday, 9);
    expect(back.profiles['mainnet']!.birthday, 7);
    expect(back.profiles.containsKey('testnet'), isFalse);
  });
}
