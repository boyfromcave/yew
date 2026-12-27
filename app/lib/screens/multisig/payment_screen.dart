// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Payments from a shared address (beta7 CL-15): a new payment (recipient, amount, expiry), co-sign
// a payment file (shown as the core computed it, signed only once its coins were compared with the
// chain), combine the signed copies and send. Payment files travel as text; only the core reads
// them. Every refusal is the core's fixed text (docs/address-types.md §7).
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../api/wallet_api.dart';
import '../../format.dart';
import '../../state/app_scope.dart';
import '../../widgets/preview_card.dart';

/// The payment file box with a Paste button.
class _FileField extends StatelessWidget {
  const _FileField({required this.controller, required this.fieldKey, this.label = 'Payment file'});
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

Widget _copyFile(MultisigDraftInfo d) => Builder(
  builder: (context) => OutlinedButton.icon(
    key: const Key('ms-copy-payment'),
    onPressed: () => Clipboard.setData(ClipboardData(text: d.text)),
    icon: const Icon(Icons.copy_rounded),
    label: const Text('Copy the payment file'),
  ),
);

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
    return Scaffold(
      appBar: AppBar(title: const Text('New payment')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            TextField(
              key: const Key('ms-to'),
              controller: _to,
              decoration: const InputDecoration(labelText: 'To (a YEC address)'),
            ),
            TextField(
              key: const Key('ms-amount'),
              controller: _amount,
              keyboardType: const TextInputType.numberWithOptions(decimal: true),
              decoration: const InputDecoration(labelText: 'Amount (YEC)'),
            ),
            TextField(
              key: const Key('ms-expiry'),
              controller: _expiry,
              keyboardType: TextInputType.number,
              decoration: const InputDecoration(labelText: 'Expires after (blocks, 4 to 34,560)'),
            ),
            const SizedBox(height: 16),
            FilledButton(key: const Key('ms-build'), onPressed: _draft == null ? _build : null, child: const Text('Make the payment file')),
            if (_draft != null) ...[
              const SizedBox(height: 16),
              MultisigDraftCard(draft: _draft!),
              Text('Send the payment file to the other key holders. Each one co-signs it.', style: Theme.of(context).textTheme.bodySmall),
              _copyFile(_draft!),
            ],
            _errorText(_error),
          ],
        ),
      ),
    );
  }
}

/// Co-sign: the core reads the file and compares its coins with the chain; the Sign button is off
/// until that comparison succeeded.
class MultisigCosignScreen extends StatefulWidget {
  const MultisigCosignScreen({super.key});

  @override
  State<MultisigCosignScreen> createState() => _MultisigCosignScreenState();
}

class _MultisigCosignScreenState extends State<MultisigCosignScreen> {
  final _file = TextEditingController();
  MultisigDraftInfo? _draft;
  MultisigDraftInfo? _signed;
  bool _acceptFee = false;
  String? _error;

  @override
  void dispose() {
    _file.dispose();
    super.dispose();
  }

  Future<void> _show() async {
    setState(() {
      _draft = null;
      _signed = null;
      _error = null;
    });
    try {
      final d = await AppScope.read(context).api.multisigDescribe(text: _file.text);
      if (mounted) setState(() => _draft = d);
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  Future<void> _sign() async {
    final d = _draft!;
    try {
      final s = await AppScope.read(context).api.multisigSign(text: d.text, acceptUnusualFee: _acceptFee ? d.unusualFeeAck : null);
      if (mounted) {
        setState(() {
          _signed = s;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final d = _draft;
    final canSign = d != null && d.checked && _signed == null && (d.unusualFeeAck == null || _acceptFee);
    return Scaffold(
      appBar: AppBar(title: const Text('Co-sign a payment')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            _FileField(controller: _file, fieldKey: const Key('ms-file')),
            OutlinedButton(key: const Key('ms-show'), onPressed: _show, child: const Text('Show the payment')),
            if (d != null) ...[
              const SizedBox(height: 12),
              MultisigDraftCard(draft: _signed ?? d),
              if (d.unusualFeeAck != null)
                CheckboxListTile(
                  key: const Key('ms-accept-fee'),
                  value: _acceptFee,
                  onChanged: (v) => setState(() => _acceptFee = v ?? false),
                  title: const Text('I accept this unusual fee'),
                ),
              FilledButton(key: const Key('ms-sign'), onPressed: canSign ? _sign : null, child: const Text('Sign')),
            ],
            if (_signed != null) ...[
              const SizedBox(height: 8),
              Text('Signed. Send the payment file back, or combine the copies and send it.', key: const Key('ms-signed-note')),
              _copyFile(_signed!),
            ],
            _errorText(_error),
          ],
        ),
      ),
    );
  }
}

/// Combine the signed copies of one payment; send once k have signed.
class MultisigCombineScreen extends StatefulWidget {
  const MultisigCombineScreen({super.key});

  @override
  State<MultisigCombineScreen> createState() => _MultisigCombineScreenState();
}

class _MultisigCombineScreenState extends State<MultisigCombineScreen> {
  final List<TextEditingController> _files = [TextEditingController(), TextEditingController()];
  MultisigDraftInfo? _draft;
  String? _sent;
  bool _acceptFee = false;
  String? _error;

  @override
  void dispose() {
    for (final f in _files) {
      f.dispose();
    }
    super.dispose();
  }

  Future<void> _combine() async {
    setState(() {
      _draft = null;
      _error = null;
    });
    try {
      final api = AppScope.read(context).api;
      final joined = await api.multisigCombine(
        texts: [
          for (final f in _files)
            if (f.text.trim().isNotEmpty) f.text,
        ],
      );
      // shown with the coins compared with the chain before anything is sent
      final d = await api.multisigDescribe(text: joined.text);
      if (mounted) setState(() => _draft = d);
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  Future<void> _send() async {
    final d = _draft!;
    try {
      final r = await AppScope.read(context).api.multisigSend(text: d.text, acceptUnusualFee: _acceptFee ? d.unusualFeeAck : null);
      if (mounted) {
        setState(() {
          _sent = r.txid;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = messageOf(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final d = _draft;
    final canSend = d != null && d.checked && d.complete && _sent == null && (d.unusualFeeAck == null || _acceptFee);
    return Scaffold(
      appBar: AppBar(title: const Text('Combine and send')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            for (final (i, f) in _files.indexed) _FileField(controller: f, fieldKey: Key('ms-file-$i'), label: 'Signed payment file ${i + 1}'),
            TextButton(key: const Key('ms-add-file'), onPressed: () => setState(() => _files.add(TextEditingController())), child: const Text('Add a file')),
            OutlinedButton(key: const Key('ms-combine-confirm'), onPressed: _combine, child: const Text('Combine')),
            if (d != null) ...[
              const SizedBox(height: 12),
              MultisigDraftCard(draft: d),
              Text('${d.signed} of ${d.needed} signed', key: const Key('ms-progress')),
              if (d.unusualFeeAck != null)
                CheckboxListTile(
                  key: const Key('ms-accept-fee'),
                  value: _acceptFee,
                  onChanged: (v) => setState(() => _acceptFee = v ?? false),
                  title: const Text('I accept this unusual fee'),
                ),
              FilledButton(key: const Key('ms-send'), onPressed: canSend ? _send : null, child: const Text('Send')),
              _copyFile(d),
            ],
            if (_sent != null) Text('Sent: ${shorten(_sent!, head: 10, tail: 6)}', key: const Key('ms-sent')),
            _errorText(_error),
          ],
        ),
      ),
    );
  }
}
