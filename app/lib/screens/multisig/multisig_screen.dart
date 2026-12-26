// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Shared addresses (beta7 CL-15; the steps of CL-4 on a phone): the wallet's co-signer key as QR
// and text, create a k-of-n shared address from the key holders' sqf… addresses (typed, pasted or
// scanned), join one with its account file, and per address: save the account file (the address
// is shown only after that), new payment, co-sign, combine and send (payment_screen.dart). Account
// and payment files travel as text (copy and paste); only the core reads them.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../api/wallet_api.dart';
import '../../format.dart';
import '../../state/app_scope.dart';
import '../../widgets/address_qr.dart';
import '../../widgets/scan_sheet.dart';
import 'payment_screen.dart';

/// §2.3 wording.
String sharedTitle(int k, int n) => 'Shared address ($k of $n)';
String sharedRule(int k, int n) => '$k of the $n key holders must sign';
const String saveFirst = 'Save the account file. Your recovery phrase alone cannot restore this address.';

/// The list of shared addresses with their balances (post-quantum, in no spendable total).
class MultisigScreen extends StatefulWidget {
  const MultisigScreen({super.key});

  @override
  State<MultisigScreen> createState() => _MultisigScreenState();
}

class _MultisigScreenState extends State<MultisigScreen> {
  List<MultisigAccountInfo> _accounts = const [];
  PqFeatures? _features;
  CosignerKeyInfo? _key;
  String? _error;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _load());
  }

  Future<void> _load() async {
    final api = AppScope.read(context).api;
    try {
      final f = await api.pqFeatures();
      final a = await api.multisigAccounts();
      if (mounted) {
        setState(() {
          _features = f;
          _accounts = a;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  bool get _active => _features?.multisig.state == FeatureState.active;

  Future<void> _newKey() async {
    try {
      final k = await AppScope.read(context).api.multisigNewKey();
      setState(() => _key = k);
    } catch (e) {
      setState(() => _error = messageOf(e));
    }
  }

  Future<void> _open(Widget screen) async {
    await Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => screen));
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: const Text('Shared addresses')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            if (!_active)
              const Padding(
                padding: EdgeInsets.only(bottom: 12),
                child: Text('Shared addresses cannot be used on this network yet.', key: Key('ms-not-active')),
              ),
            for (final a in _accounts)
              Card(
                child: ListTile(
                  key: Key('ms-account-${a.id}'),
                  title: Text(a.label.isEmpty ? sharedTitle(a.k, a.n) : '${a.label} · ${sharedTitle(a.k, a.n)}'),
                  subtitle: Text(a.saved ? shorten(a.address, head: 8, tail: 6) : saveFirst),
                  trailing: Text('${formatYec(a.balanceZat)} YEC', key: Key('ms-balance-${a.id}')),
                  onTap: () => _open(MultisigAccountScreen(account: a)),
                ),
              ),
            if (_active) ...[
              const SizedBox(height: 12),
              OutlinedButton.icon(key: const Key('ms-my-key'), onPressed: _newKey, icon: const Icon(Icons.key_rounded), label: const Text('My co-signer key')),
              if (_key != null) ...[
                const SizedBox(height: 12),
                Text('Give this address to the other key holders. It is a key of its own, never a receive address.', style: t.bodySmall),
                const SizedBox(height: 8),
                AddressQr(data: _key!.address, caption: 'Co-signer key ${_key!.index}'),
              ],
              const SizedBox(height: 12),
              FilledButton.icon(
                key: const Key('ms-create'),
                onPressed: () => _open(const MultisigCreateScreen()),
                icon: const Icon(Icons.group_add_outlined),
                label: const Text('New shared address'),
              ),
            ],
            const SizedBox(height: 12),
            OutlinedButton.icon(
              key: const Key('ms-join'),
              onPressed: () => _open(const MultisigJoinScreen()),
              icon: const Icon(Icons.file_open_outlined),
              label: const Text('Join with an account file'),
            ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(_error!, key: const Key('ms-error')),
              ),
          ],
        ),
      ),
    );
  }
}

/// Create: k, the key holders' sqf… addresses (the wallet's own co-signer key among them).
class MultisigCreateScreen extends StatefulWidget {
  const MultisigCreateScreen({super.key});

  @override
  State<MultisigCreateScreen> createState() => _MultisigCreateScreenState();
}

class _MultisigCreateScreenState extends State<MultisigCreateScreen> {
  final List<String> _keys = [];
  final _entry = TextEditingController();
  final _label = TextEditingController();
  int _k = 2;
  String? _error;
  bool _busy = false;

  @override
  void dispose() {
    _entry.dispose();
    _label.dispose();
    super.dispose();
  }

  void _add(String text) {
    final v = text.trim();
    if (v.isEmpty) return;
    setState(() {
      if (_keys.contains(v)) {
        _error = 'The same key is listed twice.';
      } else {
        _keys.add(v);
        _error = null;
      }
      _entry.clear();
    });
  }

  Future<void> _myKey() async {
    try {
      final k = await AppScope.read(context).api.multisigNewKey();
      _add(k.address);
    } catch (e) {
      setState(() => _error = messageOf(e));
    }
  }

  Future<void> _scan() async {
    final v = await scanQr(context);
    if (v != null) _add(v);
  }

  Future<void> _create() async {
    setState(() => _busy = true);
    try {
      final a = await AppScope.read(context).api.multisigCreate(k: _k, keys: List.of(_keys), label: _label.text.trim());
      if (!mounted) return;
      await Navigator.of(context).pushReplacement(MaterialPageRoute<void>(builder: (_) => MultisigAccountScreen(account: a)));
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = messageOf(e);
          _busy = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final n = _keys.length;
    final k = _k.clamp(1, n < 1 ? 1 : n);
    return Scaffold(
      appBar: AppBar(title: const Text('New shared address')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            TextField(
              key: const Key('ms-label'),
              controller: _label,
              decoration: const InputDecoration(labelText: 'Name (only in this wallet)'),
            ),
            const SizedBox(height: 12),
            for (final (i, key) in _keys.indexed)
              ListTile(
                key: Key('ms-key-$i'),
                dense: true,
                title: Text(shorten(key, head: 10, tail: 6)),
                trailing: IconButton(icon: const Icon(Icons.close), onPressed: () => setState(() => _keys.removeAt(i))),
              ),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('ms-key-entry'),
                    controller: _entry,
                    decoration: const InputDecoration(labelText: 'A key holder\'s sqf… address'),
                    onSubmitted: _add,
                  ),
                ),
                IconButton(key: const Key('ms-key-add'), tooltip: 'Add', onPressed: () => _add(_entry.text), icon: const Icon(Icons.add)),
                IconButton(key: const Key('ms-key-scan'), tooltip: 'Scan', onPressed: _scan, icon: const Icon(Icons.qr_code_scanner_rounded)),
              ],
            ),
            const SizedBox(height: 8),
            OutlinedButton(key: const Key('ms-add-my-key'), onPressed: _myKey, child: const Text('Add my key')),
            const SizedBox(height: 16),
            if (n >= 2)
              Row(
                children: [
                  const Text('Signatures needed'),
                  const Spacer(),
                  DropdownButton<int>(
                    key: const Key('ms-k'),
                    value: k,
                    items: [for (var i = 1; i <= n && i <= 5; i++) DropdownMenuItem(value: i, child: Text('$i'))],
                    onChanged: (v) => setState(() => _k = v ?? _k),
                  ),
                ],
              ),
            if (n >= 2) Text(sharedRule(k, n), key: const Key('ms-rule')),
            if (n >= 2 && n > k) Text('Losing more than ${n - k} of the keys loses the coins for good.'),
            const SizedBox(height: 16),
            FilledButton(key: const Key('ms-create-confirm'), onPressed: n >= 2 && !_busy ? _create : null, child: const Text('Create')),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(_error!, key: const Key('ms-error')),
              ),
          ],
        ),
      ),
    );
  }
}

/// Join: an account file pasted as text; watch-only when none of its keys is the wallet's.
class MultisigJoinScreen extends StatefulWidget {
  const MultisigJoinScreen({super.key});

  @override
  State<MultisigJoinScreen> createState() => _MultisigJoinScreenState();
}

class _MultisigJoinScreenState extends State<MultisigJoinScreen> {
  final _file = TextEditingController();
  final _label = TextEditingController();
  bool _watchOnly = false;
  String? _error;

  @override
  void dispose() {
    _file.dispose();
    _label.dispose();
    super.dispose();
  }

  Future<void> _paste() async {
    final d = await Clipboard.getData(Clipboard.kTextPlain);
    if (d?.text != null) setState(() => _file.text = d!.text!);
  }

  Future<void> _join() async {
    try {
      final a = await AppScope.read(context).api.multisigJoin(record: _file.text, label: _label.text.trim(), watchOnly: _watchOnly);
      if (!mounted) return;
      await Navigator.of(context).pushReplacement(MaterialPageRoute<void>(builder: (_) => MultisigAccountScreen(account: a)));
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Join a shared address')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            TextField(
              key: const Key('ms-join-file'),
              controller: _file,
              minLines: 3,
              maxLines: 8,
              decoration: const InputDecoration(labelText: 'Account file'),
            ),
            Align(
              alignment: Alignment.centerRight,
              child: TextButton(key: const Key('ms-join-paste'), onPressed: _paste, child: const Text('Paste')),
            ),
            TextField(
              key: const Key('ms-label'),
              controller: _label,
              decoration: const InputDecoration(labelText: 'Name (only in this wallet)'),
            ),
            CheckboxListTile(
              key: const Key('ms-watch-only'),
              value: _watchOnly,
              onChanged: (v) => setState(() => _watchOnly = v ?? false),
              title: const Text('Watch only (none of the keys is in this wallet)'),
            ),
            FilledButton(key: const Key('ms-join-confirm'), onPressed: _join, child: const Text('Join')),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(_error!, key: const Key('ms-error')),
              ),
          ],
        ),
      ),
    );
  }
}

/// One shared address: its keys and balance; the address only after the account file was saved.
class MultisigAccountScreen extends StatefulWidget {
  const MultisigAccountScreen({super.key, required this.account});
  final MultisigAccountInfo account;

  @override
  State<MultisigAccountScreen> createState() => _MultisigAccountScreenState();
}

class _MultisigAccountScreenState extends State<MultisigAccountScreen> {
  late MultisigAccountInfo _a = widget.account;
  String? _error;

  /// The account file goes to the clipboard (to paste into a file, a message, a note); then the
  /// address may be shown.
  Future<void> _save() async {
    final api = AppScope.read(context).api;
    try {
      final file = await api.multisigExport(id: _a.id);
      await Clipboard.setData(ClipboardData(text: file));
      final a = await api.multisigFileSaved(id: _a.id);
      if (mounted) {
        setState(() {
          _a = a;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  Future<void> _copyAgain() async {
    try {
      final file = await AppScope.read(context).api.multisigExport(id: _a.id);
      await Clipboard.setData(ClipboardData(text: file));
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  void _go(Widget screen) => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => screen));

  @override
  Widget build(BuildContext context) {
    final a = _a;
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: Text(sharedTitle(a.k, a.n))),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            Text(sharedRule(a.k, a.n), key: const Key('ms-rule')),
            const SizedBox(height: 8),
            Text('${formatYec(a.balanceZat)} YEC in ${a.coins} coins (post-quantum)', key: const Key('ms-balance'), style: t.titleMedium),
            if (a.lockedZat > 0) Text('${formatYec(a.lockedZat)} YEC in payments under way'),
            Text(a.ownKey == null ? 'Watch only' : 'Your key: co-signer key ${a.ownKey}', style: t.bodySmall),
            const SizedBox(height: 12),
            if (!a.saved) ...[
              Text(saveFirst, key: const Key('ms-save-first'), style: t.bodyMedium),
              const SizedBox(height: 8),
              FilledButton.icon(
                key: const Key('ms-save'),
                onPressed: _save,
                icon: const Icon(Icons.save_alt_rounded),
                label: const Text('Copy the account file'),
              ),
            ] else ...[
              AddressQr(data: a.address, caption: sharedTitle(a.k, a.n)),
              TextButton(key: const Key('ms-copy-file'), onPressed: _copyAgain, child: const Text('Copy the account file again')),
            ],
            const SizedBox(height: 12),
            Text('Keys', style: t.titleSmall),
            for (final (i, k) in a.keyAddresses.indexed) Text('${i + 1}. ${shorten(k, head: 10, tail: 6)}', style: t.bodySmall),
            const SizedBox(height: 16),
            if (a.saved) ...[
              if (a.ownKey != null)
                FilledButton(
                  key: const Key('ms-new-payment'),
                  onPressed: () => _go(MultisigNewPaymentScreen(account: a)),
                  child: const Text('New payment'),
                ),
              OutlinedButton(key: const Key('ms-cosign'), onPressed: () => _go(const MultisigCosignScreen()), child: const Text('Co-sign a payment file')),
              OutlinedButton(key: const Key('ms-combine'), onPressed: () => _go(const MultisigCombineScreen()), child: const Text('Combine and send')),
            ],
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(_error!, key: const Key('ms-error')),
              ),
          ],
        ),
      ),
    );
  }
}
