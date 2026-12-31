// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Shared addresses (beta7 CL-15): an address several people control, each with a key in a wallet
// of their own. Everyone gives the group a key code (public: the address of a key that signs, never
// a secret); anyone builds the address from the codes, or joins with the account file of someone
// who did; before the address is used every key holder compares its check code and counts the keys.
// A payment is made by one, signed by k of them and sent by whoever holds it when enough have
// signed (payment_screen.dart). Codes and files travel as text between the people (copy and paste,
// no server); only the core reads them.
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
  'Each person uses their own phone and their own wallet. No secret ever leaves a phone: no recovery phrase, no private key.',
  'Everyone taps "Show my key code" and posts the code to the group. It is public: nobody can spend with it.',
  'Everyone adds all the codes and chooses how many must sign, for example 2 of 3. The same codes give the same address on every phone. Or one person does it and sends the others the account file to join.',
  'Every phone shows a check code. Compare it on a call, and count the keys: one per person. Same code, right count: it is the address you agreed on.',
  'To pay, one person makes the payment and signs it, then passes it on. When enough have signed, whoever holds it taps Send.',
];
const String sharedNoServer =
    'You pass codes and files to each other yourselves, in any message app. They hold no secret, but anyone with the account file can see the balance.';

/// The fixed text of the core when a file holds none of this wallet's keys, and what to do then.
const String noKeyRefusal = 'This wallet holds none of the keys of this shared address.';
const String noKeyHelp = 'Your key code is not in this address. If you are meant to sign, do not use it and do not pay to it: ask the group to set it up again with your code.';
const String myKeyNote = 'Post this code to the group. It is public: nobody can spend with it, and it is not an address to pay to.';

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

/// The check code of a shared address, large enough to read out.
class _CheckCode extends StatelessWidget {
  const _CheckCode(this.code);
  final String code;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('Check code', style: t.labelMedium),
        FittedBox(
          fit: BoxFit.scaleDown,
          alignment: Alignment.centerLeft,
          child: SelectableText(code, key: const Key('ms-code'), maxLines: 1, style: t.headlineSmall),
        ),
        Text('The same on the phone of every key holder of this address. Compare all five groups.', style: t.bodySmall),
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
      final k = await AppScope.read(context).api.multisigMyKey();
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
                title: 'Set up a shared address',
                when: 'You have the key code of each person.',
                onTap: () => _open(const MultisigCreateScreen()),
              ),
              _Choice(
                key: const Key('ms-my-key'),
                icon: Icons.key_rounded,
                title: 'Show my key code',
                when: 'The first step for everyone. Public, safe to send.',
                onTap: _newKey,
              ),
              if (_key != null)
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      children: [
                        Text(myKeyNote, key: const Key('ms-my-key-note'), style: t.bodyMedium),
                        const SizedBox(height: 12),
                        AddressQr(data: _key!.address, caption: 'My key code ${_key!.index + 1}'),
                        const SizedBox(height: 8),
                        Text('This code stays the same until a shared address uses it. The next shared address gets a new one.', style: t.bodySmall),
                      ],
                    ),
                  ),
                ),
            ],
            _Choice(
              key: const Key('ms-join'),
              icon: Icons.file_open_outlined,
              title: 'Join with an account file',
              when: 'Someone set it up with your key code and sent you the file.',
              onTap: () => _open(const MultisigJoinScreen()),
            ),
            _Choice(
              key: const Key('ms-watch'),
              icon: Icons.visibility_outlined,
              title: 'Watch an address I hold no key of',
              when: 'See its balance only. You cannot sign.',
              onTap: () => _open(const MultisigJoinScreen(viewOnly: true)),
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
      final k = await AppScope.read(context).api.multisigMyKey();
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
            Text('2. Add one key code per person', style: t.titleSmall),
            Text('Yours, and the code each other person posted ("Show my key code" in their wallet). 2 to 16 codes. Everyone who adds the same codes gets the same address.', style: t.bodySmall),
            for (final (i, key) in _keys.indexed)
              ListTile(
                key: Key('ms-key-$i'),
                dense: true,
                leading: CircleAvatar(radius: 11, child: Text('${i + 1}', style: t.labelSmall)),
                title: Text(i == _mine ? 'My key code' : shorten(key, head: 10, tail: 6)),
                trailing: IconButton(icon: const Icon(Icons.close), tooltip: 'Remove', onPressed: () => _remove(i)),
              ),
            if (_mine == null) ...[
              const SizedBox(height: 8),
              FilledButton.tonalIcon(key: const Key('ms-add-my-key'), onPressed: _myKey, icon: const Icon(Icons.key_rounded), label: const Text('Add my key code')),
            ],
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('ms-key-entry'),
                    controller: _entry,
                    decoration: const InputDecoration(labelText: 'Another person\'s key code'),
                    onSubmitted: _add,
                  ),
                ),
                IconButton(key: const Key('ms-key-add'), tooltip: 'Add', onPressed: () => _add(_entry.text), icon: const Icon(Icons.add)),
                IconButton(key: const Key('ms-key-scan'), tooltip: 'Scan', onPressed: _scan, icon: const Icon(Icons.qr_code_scanner_rounded)),
              ],
            ),
            const SizedBox(height: 20),
            Text('3. How many must sign a payment', style: t.titleSmall),
            if (n < 2) Text('Add at least 2 key codes first.', key: const Key('ms-need-keys'), style: t.bodySmall),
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

/// Join: an account file pasted as text. As a key holder, or ([viewOnly]) to watch only.
class MultisigJoinScreen extends StatefulWidget {
  const MultisigJoinScreen({super.key, this.viewOnly = false});

  /// Follow an address this wallet holds no key of. A way of its own, so that a key holder whose
  /// key is missing from a file is refused instead of joining by a tick.
  final bool viewOnly;

  @override
  State<MultisigJoinScreen> createState() => _MultisigJoinScreenState();
}

class _MultisigJoinScreenState extends State<MultisigJoinScreen> {
  final _file = TextEditingController();
  final _label = TextEditingController();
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
      final a = await AppScope.read(context).api.multisigJoin(record: _file.text, label: _label.text.trim(), watchOnly: widget.viewOnly);
      if (!mounted) return;
      await Navigator.of(context).pushReplacement(MaterialPageRoute<void>(builder: (_) => MultisigAccountScreen(account: a)));
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text(widget.viewOnly ? 'Watch a shared address' : 'Join a shared address')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            Text(
              widget.viewOnly
                  ? 'Paste the account file of the shared address. You will see its balance. This wallet will not be able to sign.'
                  : 'Paste the account file you were sent. It lists the key codes and holds no secret. Your own key code must be in it.',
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
            const SizedBox(height: 12),
            FilledButton(key: const Key('ms-join-confirm'), onPressed: _join, child: Text(widget.viewOnly ? 'Watch' : 'Join')),
            if (_error == noKeyRefusal)
              const Padding(
                padding: EdgeInsets.only(top: 12),
                child: Text(noKeyHelp, key: Key('ms-no-key-help')),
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
  // the three things each key holder confirms before the address is used; asked again each time
  // the screen opens while the account file is not saved
  bool _countOk = false;
  bool _neededOk = false;
  bool _codeOk = false;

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
              viewOnly ? 'View only: this wallet has no key here and cannot sign.' : 'You are one of the key holders.',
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
                      Text('Check before you use it', style: t.titleSmall),
                      const SizedBox(height: 4),
                      Text('Whoever set this up could have added a key or changed the number that must sign. These three checks rule that out.', style: t.bodySmall),
                      const SizedBox(height: 8),
                      _CheckCode(a.checkCode),
                      CheckboxListTile(
                        key: const Key('ms-ok-code'),
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        value: _codeOk,
                        onChanged: (v) => setState(() => _codeOk = v ?? false),
                        title: Text(viewOnly ? 'A key holder read me the same check code, on a call or in person.' : 'Everyone read out the same check code, on a call or in person.'),
                      ),
                      CheckboxListTile(
                        key: const Key('ms-ok-count'),
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        value: _countOk,
                        onChanged: (v) => setState(() => _countOk = v ?? false),
                        title: Text(viewOnly ? 'There are ${a.n} key holders, one key each. This address has ${a.n} keys.' : 'We are ${a.n} people, one key each. This address has ${a.n} keys.'),
                      ),
                      CheckboxListTile(
                        key: const Key('ms-ok-needed'),
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        value: _neededOk,
                        onChanged: (v) => setState(() => _neededOk = v ?? false),
                        title: Text(viewOnly ? 'They agreed that ${a.k} of them must sign a payment.' : 'We agreed that ${a.k} of us must sign a payment.'),
                      ),
                      const Divider(),
                      Text(saveFirst, key: const Key('ms-save-first'), style: t.bodyMedium),
                      const SizedBox(height: 4),
                      Text('A key holder who did not set it up themselves can join with the same file.', key: const Key('ms-send-file'), style: t.bodySmall),
                      const SizedBox(height: 8),
                      FilledButton.icon(
                        key: const Key('ms-save'),
                        onPressed: _countOk && _neededOk && _codeOk ? _save : null,
                        icon: const Icon(Icons.copy_rounded),
                        label: const Text('Copy the account file'),
                      ),
                    ],
                  ),
                ),
              )
            else ...[
              _CheckCode(a.checkCode),
              const SizedBox(height: 12),
              Text('Receive', style: t.titleSmall),
              Text('Anyone can pay to this address.', style: t.bodySmall),
              if (a.balanceZat == 0)
                Text('First time? Pay a small amount in and pay it out again before you send real money.', key: const Key('ms-test-first'), style: t.bodySmall),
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
            for (final (i, k) in a.keyAddresses.indexed)
              Text('${i + 1}. ${shorten(k, head: 10, tail: 6)}${i == a.ownPlace ? ' · yours' : ''}', key: Key('ms-key-row-$i'), style: t.bodySmall),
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
