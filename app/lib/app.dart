// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The root: theme (light and dark), the one AppState, and the choice between Onboarding, the
// lock screen and the shell: Wallet and History, and a third tab only where YED is armed
// (Yellowback) or the wallet holds vaults under an active vault upgrade (Vaults; UX plan D2).
import 'dart:async';

import 'package:flutter/material.dart';

import 'screens/history.dart';
import 'screens/home.dart';
import 'screens/onboarding.dart';
import 'screens/yellowback.dart';
import 'state/app_scope.dart';
import 'state/app_state.dart';
import 'theme.dart';

class YewApp extends StatelessWidget {
  const YewApp({super.key, required this.state});

  final AppState state;

  @override
  Widget build(BuildContext context) {
    return AppScope(
      state: state,
      child: MaterialApp(
        title: 'YEW',
        debugShowCheckedModeBanner: false,
        theme: buildTheme(Brightness.light),
        darkTheme: buildTheme(Brightness.dark),
        themeMode: ThemeMode.system,
        navigatorKey: state.navigatorKey,
        home: const _Root(),
      ),
    );
  }
}

class _Root extends StatefulWidget {
  const _Root();

  @override
  State<_Root> createState() => _RootState();
}

class _RootState extends State<_Root> with WidgetsBindingObserver {
  /// When the app left the foreground while unlocked; null in the foreground.
  DateTime? _awayAt;
  Timer? _autoLock;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final app = AppScope.read(context);
      if (!app.loaded) app.load();
    });
  }

  @override
  void dispose() {
    _autoLock?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  /// Auto-lock: past the grace period in the background the wallet locks as an explicit lock
  /// does (keys dropped, the lock screen waits for a tap). The timer locks while away where the
  /// platform lets it run; the check on return covers a suspended process.
  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    final app = AppScope.read(context);
    final grace = Duration(seconds: app.settings.autoLockSeconds);
    if (s == AppLifecycleState.hidden || s == AppLifecycleState.paused) {
      if (!app.unlocked || _awayAt != null) return;
      _awayAt = DateTime.now();
      if (grace == Duration.zero) {
        _lockAway(app);
      } else {
        _autoLock = Timer(grace, () => _lockAway(app));
      }
    } else if (s == AppLifecycleState.resumed) {
      final away = _awayAt;
      _autoLock?.cancel();
      _autoLock = null;
      _awayAt = null;
      if (away != null && app.unlocked && DateTime.now().difference(away) >= grace) app.lockAndReset();
    }
  }

  void _lockAway(AppState app) {
    _autoLock = null;
    if (app.unlocked) app.lockAndReset();
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    if (!app.loaded) return const Scaffold(body: Center(child: CircularProgressIndicator()));
    if (!app.hasWallet) return const OnboardingScreen();
    if (!app.unlocked) return const LockScreen();
    return const Shell();
  }
}

class LockScreen extends StatefulWidget {
  const LockScreen({super.key});

  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  bool _busy = false;

  Future<void> _unlock() async {
    setState(() => _busy = true);
    await AppScope.read(context).unlock();
    if (mounted) setState(() => _busy = false);
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!AppScope.read(context).explicitLock) _unlock();
    });
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Text('YEW', style: t.displayLarge?.copyWith(color: c.yed)),
              const SizedBox(height: 8),
              Text('Locked', style: t.titleMedium),
              if (app.lastError != null) ...[
                const SizedBox(height: 16),
                Text(app.lastError!, key: const Key('error'), textAlign: TextAlign.center, style: TextStyle(color: c.danger)),
              ],
              const SizedBox(height: 32),
              FilledButton(key: const Key('unlock'), onPressed: _busy ? null : _unlock, child: Text(_busy ? 'Unlocking…' : 'Unlock')),
            ],
          ),
        ),
      ),
    );
  }
}

class Shell extends StatefulWidget {
  const Shell({super.key});

  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell> {
  int _tab = 0;

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    // D2: nothing of Yellowback shows until the node reports YED armed; vaults the wallet holds
    // stay reachable while the vault upgrade is active
    final third = app.yedArmed || (app.vaultActive && app.vaults.isNotEmpty);
    final pages = [const HomeScreen(), if (third) const YellowbackScreen(), const HistoryScreen()];
    final tab = _tab < pages.length ? _tab : pages.length - 1;
    return Scaffold(
      body: IndexedStack(index: tab, children: pages),
      bottomNavigationBar: NavigationBar(
        selectedIndex: tab,
        onDestinationSelected: (i) => setState(() => _tab = i),
        destinations: [
          const NavigationDestination(key: Key('tab-home'), icon: Icon(Icons.account_balance_wallet_outlined), selectedIcon: Icon(Icons.account_balance_wallet), label: 'Wallet'),
          if (third)
            NavigationDestination(key: const Key('tab-yellowback'), icon: const Icon(Icons.lock_outline_rounded), selectedIcon: const Icon(Icons.lock_rounded), label: app.yedArmed ? 'Yellowback' : 'Vaults'),
          const NavigationDestination(key: Key('tab-history'), icon: Icon(Icons.receipt_long_outlined), selectedIcon: Icon(Icons.receipt_long), label: 'History'),
        ],
      ),
    );
  }
}
