// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Payments from a shared address (beta7 CL-15). One person starts a payment and signs it, then
// passes the payment file on; each next key holder opens it, checks it and signs; whoever holds it
// when enough have signed sends it. Copies signed apart are put together when opened. A payment
// is shown as the core computed it and can be signed only once its coins were compared with the
// chain. Payment files travel as text (copy and paste, no server); only the core reads them. Every
// refusal is the core's fixed text (docs/address-types.md §7).
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../api/wallet_api.dart';
import '../../format.dart';
import '../../state/app_scope.dart';
import '../../widgets/preview_card.dart';

/// What the person holding a payment does next.
enum PaymentStep { check, sign, passOn, askHolder, send, done }

/// The next step of [d] in this wallet. [signedHere]: this wallet signed it on this screen;
/// [viewOnly]: this wallet has no key of the shared address.
PaymentStep paymentStep(MultisigDraftInfo d, {required bool signedHere, required bool viewOnly, bool sent = false}) {
  if (sent) return PaymentStep.done;
  if (!d.checked) return PaymentStep.check;
  if (d.complete) return PaymentStep.send;
  if (viewOnly) return PaymentStep.askHolder;
  return signedHere ? PaymentStep.passOn : PaymentStep.sign;
}

/// The status line: how many signed, and the next step in plain words.
String paymentStatus(MultisigDraftInfo d, PaymentStep step) {
  final count = '${d.signed} of ${d.needed} signed';
  final left = d.needed - d.signed;
  return switch (step) {
    PaymentStep.done => 'Sent. Nothing more to do.',
    PaymentStep.check => 'This payment could not be checked with the network yet. Nothing can be signed until it is.',
    PaymentStep.send => '$count. Ready: tap Send.',
    PaymentStep.sign => '$count. Your turn: read the payment above, then tap Sign.',
    PaymentStep.passOn => '$count, $left more needed. Copy the payment and send it to a key holder who has not signed yet.',
    PaymentStep.askHolder => '$count, $left more needed. This wallet is view only: send the payment to a key holder to sign.',
  };
}

/// A paste box for a payment file.
class _FileField extends StatelessWidget {
  const _FileField({required this.controller, required this.fieldKey, this.label = 'Payment'});
  final TextEditingController controller;
  final Key fieldKey;
  final String label;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      TextField(
        key: fieldKey,
        controller: controller,
        minLines: 2,
        maxLines: 6,
        decoration: InputDecoration(labelText: label),
      ),
      Align(
        alignment: Alignment.centerRight,
        child: TextButton(
          onPressed: () async {
            final d = await Clipboard.getData(Clipboard.kTextPlain);
            if (d?.text != null) controller.text = d!.text!;
          },
          child: const Text('Paste'),
        ),
      ),
    ],
  );
}

Widget _errorText(String? e) => e == null
    ? const SizedBox.shrink()
    : Padding(
        padding: const EdgeInsets.only(top: 12),
        child: Text(e, key: const Key('ms-error')),
      );

/// One payment: what it pays, who signed, and the one next step (check, sign, pass on, send).
class PaymentPanel extends StatefulWidget {
  const PaymentPanel({super.key, required this.draft});
  final MultisigDraftInfo draft;

  @override
  State<PaymentPanel> createState() => _PaymentPanelState();
}

class _PaymentPanelState extends State<PaymentPanel> {
  late MultisigDraftInfo _d = widget.draft;
  MultisigAccountInfo? _account;
  bool _signedHere = false;
  bool _acceptFee = false;
  bool _busy = false;
  String? _sent;
  String? _note;
  String? _error;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      await _findAccount();
      if (mounted && !_d.checked) await _check();
    });
  }

  Future<void> _findAccount() async {
    try {
      final all = await AppScope.read(context).api.multisigAccounts();
      final mine = all.where((a) => a.address == _d.from).firstOrNull;
      if (mounted) setState(() => _account = mine);
    } catch (_) {
      // the names of the keys are a help only
    }
  }

  Future<void> _run(Future<void> Function(WalletApi api) work) async {
    final api = AppScope.read(context).api;
    setState(() {
      _busy = true;
      _error = null;
      _note = null;
    });
    try {
      await work(api);
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
    if (mounted) setState(() => _busy = false);
  }

  Future<void> _check() => _run((api) async {
    final d = await api.multisigDescribe(text: _d.text);
    if (mounted) setState(() => _d = d);
  });

  Future<void> _sign() => _run((api) async {
    final before = _d.signed;
    final s = await api.multisigSign(text: _d.text, acceptUnusualFee: _acceptFee ? _d.unusualFeeAck : null);
    if (!mounted) return;
    setState(() {
      _d = s;
      _signedHere = true;
      _note = s.signed == before ? 'You had signed this payment already.' : null;
    });
  });

  Future<void> _send() => _run((api) async {
    final r = await api.multisigSend(text: _d.text, acceptUnusualFee: _acceptFee ? _d.unusualFeeAck : null);
    if (mounted) setState(() => _sent = r.txid);
  });

  Future<void> _copy() async {
    await Clipboard.setData(ClipboardData(text: _d.text));
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Payment copied. Paste it into a message.')));
  }

  @override
  Widget build(BuildContext context) {
    final d = _d;
    final t = Theme.of(context).textTheme;
    final a = _account;
    final step = paymentStep(d, signedHere: _signedHere, viewOnly: a != null && a.ownKey == null, sent: _sent != null);
    final feeOk = d.unusualFeeAck == null || _acceptFee;
    final copy = const Icon(Icons.copy_rounded, size: 18);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        MultisigDraftCard(draft: d),
        if (a != null)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 8),
            child: Column(
              key: const Key('ms-who'),
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                for (final (i, k) in a.keyAddresses.indexed)
                  Row(
                    children: [
                      Icon(d.signers.contains(k) ? Icons.check_circle : Icons.radio_button_unchecked, size: 16),
                      const SizedBox(width: 8),
                      Expanded(child: Text('Key ${i + 1}${i == a.ownPlace ? ' (yours)' : ''} · ${shorten(k, head: 8, tail: 6)} · ${d.signers.contains(k) ? 'signed' : 'not yet'}', style: t.bodySmall)),
                    ],
                  ),
              ],
            ),
          ),
        Card(
          color: Theme.of(context).colorScheme.secondaryContainer,
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Text(paymentStatus(d, step), key: const Key('ms-status'), style: t.titleSmall),
          ),
        ),
        if (_note != null) Text(_note!, key: const Key('ms-note'), style: t.bodySmall),
        if (d.unusualFeeAck != null && (step == PaymentStep.sign || step == PaymentStep.send))
          CheckboxListTile(
            key: const Key('ms-accept-fee'),
            value: _acceptFee,
            onChanged: (v) => setState(() => _acceptFee = v ?? false),
            title: const Text('I accept this unusual fee'),
          ),
        const SizedBox(height: 8),
        switch (step) {
          PaymentStep.check => FilledButton(key: const Key('ms-check'), onPressed: _busy ? null : _check, child: const Text('Check again')),
          PaymentStep.sign => FilledButton(key: const Key('ms-sign'), onPressed: _busy || !feeOk ? null : _sign, child: const Text('Sign')),
          PaymentStep.send => FilledButton(key: const Key('ms-send'), onPressed: _busy || !feeOk ? null : _send, child: const Text('Send')),
          PaymentStep.passOn ||
          PaymentStep.askHolder => FilledButton.icon(key: const Key('ms-copy-payment'), onPressed: _copy, icon: copy, label: const Text('Copy the payment')),
          PaymentStep.done => Text('Sent: ${shorten(_sent!, head: 10, tail: 6)}', key: const Key('ms-sent')),
        },
        if (step == PaymentStep.send)
          TextButton.icon(key: const Key('ms-copy-payment'), onPressed: _copy, icon: copy, label: const Text('Or copy it, for another key holder to send')),
        _errorText(_error),
      ],
    );
  }
}

/// Start a payment: where to, how much; then this wallet signs it and it is passed on.
class MultisigNewPaymentScreen extends StatefulWidget {
  const MultisigNewPaymentScreen({super.key, required this.account});
  final MultisigAccountInfo account;

  @override
  State<MultisigNewPaymentScreen> createState() => _MultisigNewPaymentScreenState();
}

class _MultisigNewPaymentScreenState extends State<MultisigNewPaymentScreen> {
  final _to = TextEditingController();
  final _amount = TextEditingController();
  final _expiry = TextEditingController(text: '1152');
  MultisigDraftInfo? _draft;
  String? _error;

  @override
  void dispose() {
    _to.dispose();
    _amount.dispose();
    _expiry.dispose();
    super.dispose();
  }

  Future<void> _build() async {
    final zat = parseYecZat(_amount.text);
    final expiry = int.tryParse(_expiry.text.trim());
    if (zat == null || zat <= 0) return setState(() => _error = 'Enter an amount in YEC.');
    if (expiry == null || expiry < 4 || expiry > 34560) return setState(() => _error = 'The expiry must be 4 to 34,560 blocks.');
    try {
      final d = await AppScope.read(context).api
          .multisigDraftNew(id: widget.account.id, to: _to.text.trim(), zat: zat, subtractFee: false, expiryDelta: expiry);
      if (mounted) {
        setState(() {
          _draft = d;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final a = widget.account;
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: const Text('Start a payment')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            if (_draft == null) ...[
              Text(
                'You start and sign. Then ${a.k - 1 == 0 ? 'you send it' : a.k - 1 == 1 ? '1 more key holder signs and sends it' : '${a.k - 1} more key holders sign, and the last one sends it'}.',
                key: const Key('ms-new-help'),
                style: t.bodyMedium,
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('ms-to'),
                controller: _to,
                decoration: const InputDecoration(labelText: 'To (a YEC address)'),
              ),
              TextField(
                key: const Key('ms-amount'),
                controller: _amount,
                keyboardType: const TextInputType.numberWithOptions(decimal: true),
                decoration: InputDecoration(labelText: 'Amount (YEC)', helperText: '${formatYec(a.balanceZat - a.lockedZat)} YEC free. The network fee comes on top.'),
              ),
              ExpansionTile(
                key: const Key('ms-more'),
                shape: const Border(),
                tilePadding: EdgeInsets.zero,
                title: const Text('Time to sign'),
                subtitle: const Text('How long the others have to sign. After that the payment expires and nothing is paid.'),
                children: [
                  TextField(
                    key: const Key('ms-expiry'),
                    controller: _expiry,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'Expires after (blocks, 4 to 34,560)', helperText: '1,152 blocks is about one day on mainnet.'),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              FilledButton(key: const Key('ms-build'), onPressed: _build, child: const Text('Continue')),
            ] else
              PaymentPanel(key: ValueKey(_draft!.id), draft: _draft!),
            _errorText(_error),
          ],
        ),
      ),
    );
  }
}

/// Open a payment someone sent: paste it (and any other signed copy of it), then sign or send.
class MultisigOpenPaymentScreen extends StatefulWidget {
  const MultisigOpenPaymentScreen({super.key});

  @override
  State<MultisigOpenPaymentScreen> createState() => _MultisigOpenPaymentScreenState();
}

class _MultisigOpenPaymentScreenState extends State<MultisigOpenPaymentScreen> {
  final List<TextEditingController> _files = [TextEditingController()];
  MultisigDraftInfo? _draft;
  int _opened = 0;
  String? _error;

  @override
  void dispose() {
    for (final f in _files) {
      f.dispose();
    }
    super.dispose();
  }

  /// One copy is read as it is; several signed copies of one payment are put together first. The
  /// coins are compared with the chain before anything can be signed or sent.
  Future<void> _open() async {
    setState(() {
      _draft = null;
      _error = null;
    });
    try {
      final api = AppScope.read(context).api;
      final texts = [
        for (final f in _files)
          if (f.text.trim().isNotEmpty) f.text,
      ];
      if (texts.isEmpty) return setState(() => _error = 'Paste the payment first.');
      final text = texts.length == 1 ? texts.single : (await api.multisigCombine(texts: texts)).text;
      final d = await api.multisigDescribe(text: text);
      if (mounted) {
        setState(() {
          _draft = d;
          _opened++;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: const Text('Open a payment')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            Text('Paste the payment a key holder sent you. You see what it pays before you sign.', key: const Key('ms-open-help'), style: t.bodyMedium),
            const SizedBox(height: 8),
            for (final (i, f) in _files.indexed)
              _FileField(controller: f, fieldKey: Key(i == 0 ? 'ms-file' : 'ms-file-$i'), label: i == 0 ? 'Payment' : 'Signed copy ${i + 1}'),
            TextButton(
              key: const Key('ms-add-file'),
              onPressed: () => setState(() => _files.add(TextEditingController())),
              child: const Text('Others signed separate copies? Add a copy'),
            ),
            FilledButton.tonal(key: const Key('ms-show'), onPressed: _open, child: const Text('Open')),
            if (_draft != null) ...[
              const SizedBox(height: 12),
              PaymentPanel(key: ValueKey(_opened), draft: _draft!),
            ],
            _errorText(_error),
          ],
        ),
      ),
    );
  }
}
