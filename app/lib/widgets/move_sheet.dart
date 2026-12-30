// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Move (yew-shielded plan S4): one sheet, two directions, between the wallet's own private and
// public YEC. To private spends public YEC only (never the amount reserved for fees, never
// YED); to public reveals the amount on the chain, said in the preview. The preview card and
// the slider are the Send ones; the first move fetches the proving files once, like a private
// send. Opened from Home ("Move…") and from "Move YEC to public first" with the shortfall.
// UX plan P4: no "To private" under Sapling no-deposit (it would move value into Sapling, D5);
// "To Falcon" where Falcon is active: public YEC to the wallet's own Falcon address (a send to a
// post-quantum address, the core's ECC -> post-quantum path).
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';
import '../format.dart';
import '../state/app_scope.dart';
import '../state/app_state.dart';
import '../theme.dart';
import 'address_linking.dart';
import 'params_sheet.dart';
import 'preview_card.dart';
import 'slide_to_confirm.dart';

/// Show the Move sheet, starting in [direction] with [amountZat] filled in (null: empty).
/// Returns true when a move was sent.
/// [all] starts with "Move all" on (a shortfall larger than what can move).
Future<bool> showMoveSheet(BuildContext context, {MoveDirection direction = MoveDirection.toPrivate, int? amountZat, bool all = false}) async {
  final sent = await showModalBottomSheet<bool>(
    context: context,
    isScrollControlled: true,
    showDragHandle: true,
    builder: (_) => MoveSheet(direction: direction, amountZat: amountZat, all: all),
  );
  return sent ?? false;
}

class MoveSheet extends StatefulWidget {
  const MoveSheet({super.key, required this.direction, this.amountZat, this.all = false});
  final MoveDirection direction;
  final int? amountZat;
  final bool all;

  @override
  State<MoveSheet> createState() => _MoveSheetState();
}

/// A direction of the sheet: the core's two moves, and the send to the own Falcon address.
enum MoveTo { private, public, falcon }

class _MoveSheetState extends State<MoveSheet> {
  late MoveTo _dir = widget.direction == MoveDirection.toPrivate ? MoveTo.private : MoveTo.public;
  late final _amount = TextEditingController(text: widget.amountZat == null ? '' : formatYec(widget.amountZat!));
  late bool _all = widget.all;
  bool _busy = false;
  String? _error;
  YecPreview? _preview;
  SendResult? _result;

  @override
  void dispose() {
    _amount.dispose();
    super.dispose();
  }

  void _reset() => setState(() {
    _preview = null;
    _error = null;
  });

  /// The own Falcon address, where Falcon is active.
  String? _falconAddress(AppState app) => app.falconActive ? app.receivePqFalcon?.address : null;

  Future<void> _makePreview() async {
    final app = AppScope.read(context);
    final all = _all && _dir != MoveTo.falcon;
    final zat = all ? null : parseYecZat(_amount.text);
    if (!all && (zat == null || zat <= 0)) {
      setState(() => _error = 'Enter an amount in YEC, up to eight decimals');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      // beta2 D-5: shielding coins of several public addresses together links them; the core
      // asks first (its text, verbatim)
      final falcon = _falconAddress(app);
      Future<YecPreview> build(bool link) {
        if (_dir == MoveTo.falcon && falcon != null) return app.api.sendYecPreview(to: falcon, zat: zat!, sendEverything: false, allowLinking: link);
        return app.api.movePreview(direction: _dir == MoveTo.private ? MoveDirection.toPrivate : MoveDirection.toPublic, amountZat: zat, allowLinking: link);
      }

      YecPreview p;
      try {
        p = await build(false);
      } catch (e) {
        if (kindOf(e) != ErrorKind.addressLinkingNeeded) rethrow;
        if (!mounted || !await askAddressLinking(context, messageOf(e))) return;
        p = await build(true);
      }
      setState(() => _preview = p);
    } catch (e) {
      setState(() => _error = messageOf(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirm() async {
    final app = AppScope.read(context);
    try {
      if (_preview!.paramsNeeded && !await preparePrivateSending(context)) return;
      if (_dir == MoveTo.falcon) {
        final r = await app.api.sendYecConfirm(previewId: _preview!.previewId);
        setState(() => _result = r);
        await app.refresh();
        return;
      }
      SendResult r;
      try {
        r = await app.api.moveConfirm(previewId: _preview!.previewId);
      } catch (e) {
        if (kindOf(e) != ErrorKind.paramsMissing || !mounted || !await preparePrivateSending(context)) rethrow;
        r = await app.api.moveConfirm(previewId: _preview!.previewId);
      }
      setState(() => _result = r);
      await app.refresh();
    } catch (e) {
      setState(() {
        _error = messageOf(e);
        _preview = null;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final b = app.balances;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    // D5: no move into Sapling under no-deposit
    final canPrivate = !app.noDepositActive;
    final falcon = _falconAddress(app);
    if ((_dir == MoveTo.private && !canPrivate) || (_dir == MoveTo.falcon && falcon == null)) _dir = MoveTo.public;
    final toPrivate = _dir == MoveTo.private;
    final toFalcon = _dir == MoveTo.falcon;
    final p = _preview;
    final inset = MediaQuery.of(context).viewInsets.bottom;
    if (_result != null) {
      return Padding(
        padding: const EdgeInsets.fromLTRB(24, 0, 24, 32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.check_circle_rounded, size: 72, color: c.yec),
            const SizedBox(height: 12),
            Text('Moved', style: t.headlineSmall),
            const SizedBox(height: 4),
            Text('It shows in ${toPrivate ? 'Private' : toFalcon ? 'Falcon' : 'Public'} after the next block.', style: t.bodyMedium),
            const SizedBox(height: 8),
            SelectableText(_result!.txid, key: const Key('move-txid'), textAlign: TextAlign.center, style: t.bodySmall),
            const SizedBox(height: 20),
            FilledButton(key: const Key('move-done'), onPressed: () => Navigator.of(context).pop(true), child: const Text('Done')),
          ],
        ),
      );
    }
    return Padding(
      padding: EdgeInsets.fromLTRB(20, 0, 20, 24 + inset),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('Move YEC', style: t.titleLarge),
            const SizedBox(height: 12),
            SegmentedButton<MoveTo>(
              key: const Key('move-direction'),
              segments: [
                if (canPrivate) const ButtonSegment(value: MoveTo.private, label: Text('To private'), icon: Icon(Icons.lock_rounded)),
                const ButtonSegment(value: MoveTo.public, label: Text('To public'), icon: Icon(Icons.public_rounded)),
                if (falcon != null) const ButtonSegment(value: MoveTo.falcon, label: Text('To Falcon'), icon: Icon(Icons.shield_outlined)),
              ],
              selected: {_dir},
              onSelectionChanged: p != null
                  ? null
                  : (s) => setState(() {
                      _dir = s.first;
                      _error = null;
                    }),
            ),
            const SizedBox(height: 12),
            Text(
              toPrivate
                  ? '${formatYec(b.yecZat)} YEC public can move. ${formatYec(b.yecReservedZat)} YEC stays reserved for fees.'
                  : toFalcon
                  ? '${formatYec(b.yecZat)} YEC public can move to your Falcon address.'
                  : '${formatYec(b.yecShieldedSpendableZat)} YEC private can move. The amount will be visible on the chain.',
              key: const Key('move-available'),
              style: t.bodyMedium?.copyWith(color: c.pending),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('move-amount'),
              controller: _amount,
              enabled: p == null && (toFalcon || !_all),
              keyboardType: const TextInputType.numberWithOptions(decimal: true),
              onChanged: (_) => _reset(),
              style: t.headlineMedium,
              decoration: const InputDecoration(labelText: 'Amount in YEC', suffixText: 'YEC'),
            ),
            if (!toFalcon)
            SwitchListTile(
              key: const Key('move-all'),
              value: _all,
              onChanged: p != null ? null : (v) => setState(() => _all = v),
              title: const Text('Move all'),
              subtitle: const Text('Less the network fee'),
              contentPadding: EdgeInsets.zero,
            ),
            if (p == null)
              FilledButton(
                key: const Key('move-preview'),
                onPressed: _busy ? null : _makePreview,
                style: FilledButton.styleFrom(backgroundColor: c.yec),
                child: Text(_busy ? 'Building…' : 'Preview'),
              ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(_error!, key: const Key('move-error'), style: t.bodyMedium?.copyWith(color: c.danger)),
            ],
            if (p != null) ...[
              YecPreviewCard(
                p,
                toLabel: toPrivate ? 'your private balance' : toFalcon ? 'your Falcon address' : 'your public balance',
                revealText: 'The amount will be visible on the chain',
              ),
              const SizedBox(height: 16),
              SlideToConfirm(label: 'Slide to move ${formatYec(p.amountZat)} YEC', color: c.yec, onConfirmed: _confirm),
              TextButton(key: const Key('move-cancel'), onPressed: _reset, child: const Text('Cancel')),
            ],
          ],
        ),
      ),
    );
  }
}
