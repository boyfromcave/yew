// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Shared addresses (beta7 CL-15): an address several people control, each with a key in a wallet
// of their own. One person collects the keys (QR or text) and sets it up, the others join with its
// account file; a payment is made by one, signed by k of them and sent by whoever holds it when
// enough have signed (payment_screen.dart). Keys and files travel as text between the people (copy
// and paste, no server); only the core reads them.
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

/// "How it works", the same steps the screens follow.
const List<String> sharedSteps = [
  'Each person uses their own phone and their own wallet. Nobody gives away a recovery phrase.',
  'One person sets it up. Everyone else taps "Show my key" and sends that key to them.',
  'The one who sets it up adds every key and chooses how many must sign a payment, for example 2 of 3.',
  'They send the account file to the others, who tap "Join". Now everyone sees the same address and balance.',
  'To pay, one person makes the payment and signs it, then passes it on. When enough have signed, whoever holds it taps Send.',
];
const String sharedNoServer =
    'You pass keys and files to each other yourselves, in any message app. They hold no secret, but anyone with the account file can see the balance.';

class HowItWorks extends StatelessWidget {
  const HowItWorks({super.key});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Column(
      key: const Key('ms-how'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('Money that several people control together. No one can spend it alone.', style: t.bodyMedium),
        const SizedBox(height: 8),
        for (final (i, step) in sharedSteps.indexed)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                CircleAvatar(radius: 11, child: Text('${i + 1}', style: t.labelSmall)),
                const SizedBox(width: 10),
                Expanded(child: Text(step, style: t.bodyMedium)),
              ],
            ),
          ),
        const SizedBox(height: 4),
        Text(sharedNoServer, style: t.bodySmall),
      ],
    );
  }
}

/// One choice on the list screen: what it is and when to pick it.
class _Choice extends StatelessWidget {
  const _Choice({super.key, required this.icon, required this.title, required this.when, required this.onTap});
  final IconData icon;
  final String title;
  final String when;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Card(
    child: ListTile(leading: Icon(icon), title: Text(title), subtitle: Text(when), trailing: const Icon(Icons.chevron_right), onTap: onTap),
  );
}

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
            Card(
              child: _accounts.isEmpty
                  ? const Padding(padding: EdgeInsets.all(16), child: HowItWorks())
                  : const ExpansionTile(
                      key: Key('ms-how-toggle'),
                      shape: Border(),
                      title: Text('How it works'),
                      childrenPadding: EdgeInsets.fromLTRB(16, 0, 16, 16),
                      children: [HowItWorks()],
                    ),
            ),
            for (final a in _accounts)
              Card(
                child: ListTile(
                  key: Key('ms-account-${a.id}'),
                  leading: const Icon(Icons.groups_outlined),
                  title: Text(a.label.isEmpty ? sharedTitle(a.k, a.n) : a.label),
                  subtitle: Text(a.saved ? sharedRule(a.k, a.n) : 'Next step: save the account file'),
                  trailing: Text('${formatYec(a.balanceZat)} YEC', key: Key('ms-balance-${a.id}')),
                  onTap: () => _open(MultisigAccountScreen(account: a)),
                ),
              ),
            const SizedBox(height: 12),
            if (_active) ...[
              _Choice(
                key: const Key('ms-create'),
                icon: Icons.group_add_outlined,
                title: 'Set up a new shared address',
                when: 'You collect one key from each person.',
                onTap: () => _open(const MultisigCreateScreen()),
              ),
              _Choice(
                key: const Key('ms-my-key'),
                icon: Icons.key_rounded,
                title: 'Show my key',
                when: 'Someone else sets it up and asked for your key.',
                onTap: _newKey,
              ),
              if (_key != null)
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      children: [
                        Text(
                          'Send this key to the person who sets up the shared address. It is not a secret, and it is not an address to pay to.',
                          key: const Key('ms-my-key-note'),
                          style: t.bodyMedium,
                        ),
                        const SizedBox(height: 12),
                        AddressQr(data: _key!.address, caption: 'My key ${_key!.index + 1}'),
                        const SizedBox(height: 8),
                        Text('Each tap makes a new key. Use one key for one shared address.', style: t.bodySmall),
                      ],
                    ),
                  ),
                ),
            ],
            _Choice(
              key: const Key('ms-join'),
              icon: Icons.file_open_outlined,
              title: 'Join with an account file',
              when: 'The person who set it up sent you the file.',
              onTap: () => _open(const MultisigJoinScreen()),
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

/// Set up: one key per person (this wallet's own among them), then how many must sign.
class MultisigCreateScreen extends StatefulWidget {
  const MultisigCreateScreen({super.key});

  @override
  State<MultisigCreateScreen> createState() => _MultisigCreateScreenState();
}

class _MultisigCreateScreenState extends State<MultisigCreateScreen> {
  final List<String> _keys = [];
  /// The place of this wallet's own key in [_keys].
  int? _mine;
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
      if (_keys.isNotEmpty && _keys.last == k.address) setState(() => _mine = _keys.length - 1);
    } catch (e) {
      setState(() => _error = messageOf(e));
    }
  }

  void _remove(int i) => setState(() {
    _keys.removeAt(i);
    final mine = _mine;
    if (mine == i) {
      _mine = null;
    } else if (mine != null && mine > i) {
      _mine = mine - 1;
    }
  });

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
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: const Text('New shared address')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            Text('1. Give it a name', style: t.titleSmall),
            const SizedBox(height: 8),
            TextField(
              key: const Key('ms-label'),
              controller: _label,
              decoration: const InputDecoration(labelText: 'Name (only you see it)', hintText: 'Family savings'),
            ),
            const SizedBox(height: 20),
            Text('2. Add one key per person', style: t.titleSmall),
            Text('Yours, and the key each other person sent you ("Show my key" in their wallet). 2 to 16 keys.', style: t.bodySmall),
            for (final (i, key) in _keys.indexed)
              ListTile(
                key: Key('ms-key-$i'),
                dense: true,
                leading: CircleAvatar(radius: 11, child: Text('${i + 1}', style: t.labelSmall)),
                title: Text(i == _mine ? 'My key' : shorten(key, head: 10, tail: 6)),
                trailing: IconButton(icon: const Icon(Icons.close), tooltip: 'Remove', onPressed: () => _remove(i)),
              ),
            if (_mine == null) ...[
              const SizedBox(height: 8),
              FilledButton.tonalIcon(key: const Key('ms-add-my-key'), onPressed: _myKey, icon: const Icon(Icons.key_rounded), label: const Text('Add my key')),
            ],
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('ms-key-entry'),
                    controller: _entry,
                    decoration: const InputDecoration(labelText: 'Another person\'s key'),
                    onSubmitted: _add,
                  ),
                ),
                IconButton(key: const Key('ms-key-add'), tooltip: 'Add', onPressed: () => _add(_entry.text), icon: const Icon(Icons.add)),
                IconButton(key: const Key('ms-key-scan'), tooltip: 'Scan', onPressed: _scan, icon: const Icon(Icons.qr_code_scanner_rounded)),
              ],
            ),
            const SizedBox(height: 20),
            Text('3. How many must sign a payment', style: t.titleSmall),
            if (n < 2) Text('Add at least 2 keys first.', key: const Key('ms-need-keys'), style: t.bodySmall),
            if (n >= 2)
              Row(
                children: [
                  const Text('Must sign'),
                  const Spacer(),
                  DropdownButton<int>(
                    key: const Key('ms-k'),
                    value: k,
                    items: [for (var i = 1; i <= n && i <= 5; i++) DropdownMenuItem(value: i, child: Text('$i of $n'))],
                    onChanged: (v) => setState(() => _k = v ?? _k),
                  ),
                ],
              ),
            if (n >= 2) Text(sharedRule(k, n), key: const Key('ms-rule')),
            if (n >= 2 && k == 1) Text('Any one of them can spend everything alone.', key: const Key('ms-one-warning'), style: t.bodySmall),
            if (n >= 2 && n > k) Text('If more than ${n - k} of the keys are lost, the money is lost for good.', style: t.bodySmall),
            if (n >= 2 && n == k) Text('If one key is lost, the money is lost for good.', style: t.bodySmall),
            if (n > 5) Text('At most 5 can be asked to sign.', style: t.bodySmall),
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

/// Join: an account file pasted as text; view only when none of its keys is the wallet's.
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
            Text(
              'Paste the account file the person who set up the shared address sent you. It lists the keys; it holds no secret.',
              key: const Key('ms-join-help'),
              style: Theme.of(context).textTheme.bodyMedium,
            ),
            const SizedBox(height: 8),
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
              decoration: const InputDecoration(labelText: 'Name (only you see it)'),
            ),
            CheckboxListTile(
              key: const Key('ms-watch-only'),
              value: _watchOnly,
              onChanged: (v) => setState(() => _watchOnly = v ?? false),
              title: const Text('View only'),
              subtitle: const Text('None of the keys is mine. I only want to see the balance.'),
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

  /// The account file goes to the clipboard (to paste into a message, a note, a file); then the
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
        _copied();
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  Future<void> _copyAgain() async {
    try {
      final file = await AppScope.read(context).api.multisigExport(id: _a.id);
      await Clipboard.setData(ClipboardData(text: file));
      if (mounted) _copied();
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  void _copied() => ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Account file copied. Paste it into a message to the others, and keep a copy.')));

  void _go(Widget screen) => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => screen));

  @override
  Widget build(BuildContext context) {
    final a = _a;
    final t = Theme.of(context).textTheme;
    final viewOnly = a.ownKey == null;
    return Scaffold(
      appBar: AppBar(title: Text(a.label.isEmpty ? sharedTitle(a.k, a.n) : a.label)),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            Text('${formatYec(a.balanceZat)} YEC', key: const Key('ms-balance'), style: t.headlineSmall),
            Text('Everyone who joined sees this balance. It is not part of the money you can spend alone.', style: t.bodySmall),
            if (a.lockedZat > 0) Text('${formatYec(a.lockedZat)} YEC is in a payment that is being signed.', key: const Key('ms-locked'), style: t.bodySmall),
            const SizedBox(height: 8),
            Text('${sharedTitle(a.k, a.n)}: ${sharedRule(a.k, a.n)}.', key: const Key('ms-rule')),
            Text(
              viewOnly ? 'View only: this wallet has no key here and cannot sign.' : 'You are one of the key holders (my key ${a.ownKey! + 1}).',
              key: const Key('ms-role'),
              style: t.bodySmall,
            ),
            const SizedBox(height: 12),
            if (!a.saved)
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text('Next step', style: t.titleSmall),
                      const SizedBox(height: 4),
                      Text(saveFirst, key: const Key('ms-save-first'), style: t.bodyMedium),
                      const SizedBox(height: 4),
                      Text('Send the same file to every other key holder. They join with it.', key: const Key('ms-send-file'), style: t.bodyMedium),
                      const SizedBox(height: 8),
                      FilledButton.icon(
                        key: const Key('ms-save'),
                        onPressed: _save,
                        icon: const Icon(Icons.copy_rounded),
                        label: const Text('Copy the account file'),
                      ),
                    ],
                  ),
                ),
              )
            else ...[
              Text('Receive', style: t.titleSmall),
              Text('Anyone can pay to this address.', style: t.bodySmall),
              const SizedBox(height: 8),
              AddressQr(data: a.address, caption: sharedTitle(a.k, a.n)),
              const SizedBox(height: 16),
              Text('Pay', style: t.titleSmall),
              Text('${a.k} of the ${a.n} must sign, one after the other. The last one sends.', key: const Key('ms-pay-help'), style: t.bodySmall),
              const SizedBox(height: 8),
              if (!viewOnly)
                FilledButton.icon(
                  key: const Key('ms-new-payment'),
                  onPressed: () => _go(MultisigNewPaymentScreen(account: a)),
                  icon: const Icon(Icons.north_east_rounded),
                  label: const Text('Start a payment'),
                ),
              const SizedBox(height: 8),
              OutlinedButton.icon(
                key: const Key('ms-open-payment'),
                onPressed: () => _go(const MultisigOpenPaymentScreen()),
                icon: const Icon(Icons.draw_outlined),
                label: Text(viewOnly ? 'Open a payment someone sent me' : 'Sign a payment someone sent me'),
              ),
              const SizedBox(height: 16),
              Text('For the others', style: t.titleSmall),
              Text('A key holder who has not joined yet needs the account file.', style: t.bodySmall),
              TextButton(key: const Key('ms-copy-file'), onPressed: _copyAgain, child: const Text('Copy the account file again')),
            ],
            const SizedBox(height: 12),
            Text('The ${a.n} keys', style: t.titleSmall),
            for (final (i, k) in a.keyAddresses.indexed) Text('${i + 1}. ${shorten(k, head: 10, tail: 6)}', style: t.bodySmall),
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
