// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Send (plan §5.1, §3.7 item 4): asset toggle YED/YEC, address (paste, scan), amount,
// preview (fee in YEC, dry-run verdict for YED), slide to confirm, result. Every error the
// core returns is shown verbatim; a gate refusal is the node's verdict. Post-quantum addresses
// (D-Q-20/D-Q-21): YEC goes to `sq…`, YED to a 53-character `yb…`. Private sending
// (yew-shielded plan §3): the YEC address field also takes `ys1…`, which shows an optional
// message (memo) field; the core funds privacy first and the preview says when a payment
// leaves the private balance; the first private send fetches the proving files once.
// Sends between address types (beta2 D-8): where the wallet holds YEC at its own post-quantum
// addresses, a "From" chooser offers each of them beside the automatic (private first) funding;
// the core plans and signs the post-quantum send (the planner yewd uses) and the preview shows
// the fee, the size and the signing time before the slider. Plain YEC goes to `s…`, `sqf…`
// (FN-DSA-512) or `sqs…` (SLH-DSA); YED to `yb…`/`ybf…`/`ybs…`.
// UX plan P4: the asset toggle only where YED is armed (D2), else the screen is YEC; the source
// chooser always shows, each row with its balance and fee class; Automatic where post-quantum is
// active pays from private, then public, then the largest Falcon address that covers the send
// (D3; never SLH-DSA or Bonsai automatically); under Sapling no-deposit a `ys1…` is paid from
// the private balance only (D5).
import 'dart:convert' show utf8;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../api/wallet_api.dart';
import '../format.dart';
import '../state/app_scope.dart';
import '../state/app_state.dart';
import '../theme.dart';
import '../widgets/address_linking.dart';
import '../widgets/memo_field.dart';
import '../widgets/note_lookup.dart';
import '../widgets/params_sheet.dart';
import '../widgets/preview_card.dart';
import '../widgets/scan_sheet.dart';
import '../widgets/send_error_card.dart';
import '../widgets/send_result.dart';
import '../widgets/slide_to_confirm.dart';
import '../widgets/unusual_fee.dart';

enum Asset { yed, yec }

/// Why a valid address of `kind` (`validateAddress`) is not a destination for `asset`, or null.
/// The post-quantum forms are asset-bound (D-Q-20/D-Q-21): plain YEC goes to `sq…` (testnet
/// `tq…`, regtest `rq…`), YED to the 53-character `yb…` Falcon holder (`yt…`, `yr…`); the core's
/// builders refuse the other way round too, this says so before the preview.
String? destinationMismatch(Asset asset, String kind) {
  if (asset == Asset.yec && kind == 'pq') {
    return 'This is a post-quantum YED address (ybf…/ybs…). To send YEC to the same wallet, ask for its sqf… or sqs… address.';
  }
  if (asset == Asset.yed && kind == 'pq_yec') {
    return 'This is a post-quantum YEC address (sqf…/sqs…): it receives YEC, not YED. Ask for a yb… address.';
  }
  return null;
}

class SendScreen extends StatefulWidget {
  const SendScreen({super.key, this.asset = Asset.yed});
  final Asset asset;

  @override
  State<SendScreen> createState() => _SendScreenState();
}

class _SendScreenState extends State<SendScreen> {
  late Asset _asset = widget.asset;
  final _address = TextEditingController();
  final _amount = TextEditingController();
  final _memo = TextEditingController();
  bool _everything = false;
  bool _busy = false;
  String? _error;
  bool _needYec = false;
  YecPreview? _yec;
  YedPreview? _yed;

  /// The source (beta2 D-8): null = automatic (private first, then public ECC), [privateSource]
  /// = the private balance (to a post-quantum recipient, beta2 D-2), else one of the wallet's
  /// post-quantum addresses.
  String? _from;

  /// The From value of the private balance (never an address).
  static const privateSource = 'private';
  PqSendPreviewInfo? _pq;

  /// Set when the server refused [_pq]'s shared signature and the core signed the send again
  /// (ErrorKind.sendRebuilt): [_pq] is then the rebuilt send, shown with this notice, and the
  /// next slide is its own confirmation, naming its fee.
  PqSendRebuiltInfo? _rebuilt;
  SendResult? _result;

  @override
  void dispose() {
    _address.dispose();
    _amount.dispose();
    _memo.dispose();
    super.dispose();
  }

  void _reset() => setState(() {
    _yec = null;
    _yed = null;
    _pq = null;
    _rebuilt = null;
    _bonsaiLeftAfter = null;
    _error = null;
    _needYec = false;
  });

  /// The signatures a Bonsai source's key has left after [_pq] (a lower bound), else null.
  int? _bonsaiLeftAfter;

  /// The recipient is a private (`ys1…`) address of the wallet's network (the core decides).
  bool _toPrivate(AppState app) =>
      app.api.validateAddress(network: app.settings.network, address: _address.text.trim()).kind == 'sapling';

  int get _memoBytes => utf8.encode(_memo.text).length;

  Future<void> _preview() async {
    final app = AppScope.read(context);
    final to = _address.text.trim();
    final private = _toPrivate(app);
    if (private && _asset == Asset.yed) {
      setState(() => _error = 'YED can only be sent to a public address (yb… or s…).');
      return;
    }
    if (!private) {
      final check = app.api.validateAddress(network: app.settings.network, address: to);
      if (!check.valid) {
        setState(() => _error = check.message.isEmpty ? 'Not a valid address' : check.message);
        return;
      }
      final wrongAsset = destinationMismatch(_asset, check.kind);
      if (wrongAsset != null) {
        setState(() => _error = wrongAsset);
        return;
      }
    }
    if (private && _memoBytes > maxMemoBytes) {
      setState(() => _error = 'The message is too long: at most $maxMemoBytes bytes.');
      return;
    }
    // D5: under no-deposit only the private balance pays a ys1…; say so before any build
    if (private && _asset == Asset.yec && app.noDepositActive) {
      final zat = parseYecZat(_amount.text);
      final have = app.balances.yecShieldedSpendableZat;
      if (zat != null && zat > have) {
        setState(() => _error = noDepositShortText(have));
        return;
      }
    }
    setState(() {
      _busy = true;
      _error = null;
      _needYec = false;
    });
    try {
      if (_asset == Asset.yed) {
        final cents = parseYedCents(_amount.text);
        if (cents == null || cents <= 0) throw const YewError(kind: ErrorKind.input, message: 'Enter an amount in dollars, like 12.34');
        final p = await app.api.sendYedPreview(recipients: [Recipient(address: to, cents: cents)]);
        setState(() => _yed = p);
      } else {
        if (_from == privateSource) {
          // from the private balance to a post-quantum address (beta2 D-2): proven at the
          // preview, the proving-files sheet first if needed; the core's refusals verbatim
          final zat = parseYecZat(_amount.text);
          if (zat == null || zat <= 0) throw const YewError(kind: ErrorKind.input, message: 'Enter an amount in YEC, up to eight decimals');
          // review YEW-REVIEW-8 M1: the notes' transactions come from the wallet's store; asking
          // the server for missing ones needs the user's go-ahead (the core's text, verbatim)
          var allowLookup = false;
          PqSendPreviewInfo? p;
          for (var attempt = 0; attempt < 3 && p == null; attempt++) {
            try {
              p = await app.api.privatePqSendPreview(to: to, zat: zat, allowNoteLookup: allowLookup);
            } catch (e) {
              if (kindOf(e) == ErrorKind.paramsMissing) {
                if (!mounted || !await preparePrivateSending(context)) return;
              } else if (kindOf(e) == ErrorKind.noteLookupNeeded && !allowLookup) {
                if (!mounted || !await askNoteLookup(context, messageOf(e))) return;
                allowLookup = true;
              } else {
                rethrow;
              }
            }
          }
          if (p == null) return;
          setState(() => _pq = p);
          return;
        }
        if (_from != null) {
          // from a post-quantum address: the core's refusals (the policy, the fee cap,
          // insufficient funds) are shown verbatim. A private (ys1…) recipient is proven at the
          // preview (beta2 item 5): the first time, the one-time proving-files sheet, then the
          // preview again.
          final zat = parseYecZat(_amount.text);
          if (zat == null || zat <= 0) throw const YewError(kind: ErrorKind.input, message: 'Enter an amount in YEC, up to eight decimals');
          PqSendPreviewInfo p;
          try {
            p = await app.api.pqSendPreview(from: _from!, to: to, zat: zat);
          } catch (e) {
            if (kindOf(e) != ErrorKind.paramsMissing) rethrow;
            if (!mounted || !await preparePrivateSending(context)) return;
            p = await app.api.pqSendPreview(from: _from!, to: to, zat: zat);
          }
          final left = await _bonsaiLeft(app, p);
          setState(() {
            _pq = p;
            _bonsaiLeftAfter = left;
          });
          return;
        }
        final everything = _everything && !private;
        final zat = everything ? app.balances.yecZat + app.balances.yecReservedZat - 1000 : parseYecZat(_amount.text);
        if (zat == null || zat <= 0) throw const YewError(kind: ErrorKind.input, message: 'Enter an amount in YEC, up to eight decimals');
        final memo = private && _memo.text.trim().isNotEmpty ? _memo.text : null;
        // beta2 D-5: one public address's coins by default; combining several links them, so
        // the core asks first (its text, verbatim) and builds it only with the go-ahead
        YecPreview p;
        try {
          try {
            p = await app.api.sendYecPreview(to: to, zat: zat, sendEverything: everything, memo: memo);
          } catch (e) {
            if (kindOf(e) != ErrorKind.addressLinkingNeeded) rethrow;
            if (!mounted || !await askAddressLinking(context, messageOf(e))) return;
            p = await app.api.sendYecPreview(to: to, zat: zat, sendEverything: everything, allowLinking: true, memo: memo);
          }
        } catch (e) {
          // D3: private and public fall short; where post-quantum is active the largest Falcon
          // address that covers the send pays it, its change back to that address
          final falcon = everything || (private && app.noDepositActive) ? null : automaticFalconSource(app, zat);
          if (falcon == null || kindOf(e) != ErrorKind.needYecForFees) rethrow;
          PqSendPreviewInfo q;
          try {
            q = await app.api.pqSendPreview(from: falcon.address, to: to, zat: zat);
          } catch (pqError) {
            if (kindOf(pqError) != ErrorKind.paramsMissing) rethrow;
            if (!mounted || !await preparePrivateSending(context)) return;
            q = await app.api.pqSendPreview(from: falcon.address, to: to, zat: zat);
          }
          setState(() => _pq = q);
          return;
        }
        setState(() => _yec = p);
      }
    } catch (e) {
      setState(() {
        final short = _asset == Asset.yec && kindOf(e) == ErrorKind.needYecForFees;
        _error = short ? yecShortText(messageOf(e), app.pqSources, parseYecZat(_amount.text) ?? 0) : sendErrorText(messageOf(e));
        // the YED fee card for a YED send only
        _needYec = _asset == Asset.yed && kindOf(e) == ErrorKind.needYecForFees;
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _confirm() async {
    final app = AppScope.read(context);
    try {
      // First private send: the one-time proving-files sheet; the preview stays valid.
      if (_yec != null && _yec!.paramsNeeded && !await preparePrivateSending(context)) return;
      if (!mounted) return;
      final SendResult r;
      if (_yed != null) {
        // review YEW-REVIEW-4 M2: an unusual fee needs its own confirmation
        final ack = await acceptUnusualFee(context, note: _yed!.feeNote, ack: _yed!.unusualFeeAck);
        r = await app.api.sendYedConfirm(previewId: _yed!.previewId, acceptUnusualFee: ack);
      } else if (_pq != null) {
        // an unusual fee's acknowledgement is the shown send's own, the rebuilt one's included
        final ack = await acceptUnusualFee(context, note: _pq!.feeNote, ack: _pq!.unusualFeeAck);
        if (_rebuilt != null) {
          // the second confirmation: of the rebuilt send, by the fee the card shows
          r = await app.api.pqSendConfirmRebuilt(previewId: _pq!.previewId, feeZat: _pq!.feeZat, acceptUnusualFee: ack);
        } else {
          try {
            r = await app.api.pqSendConfirm(previewId: _pq!.previewId, acceptUnusualFee: ack);
          } catch (e) {
            if (kindOf(e) != ErrorKind.sendRebuilt) rethrow;
            // nothing was sent: the send was signed again under the same id. Show it; only a new
            // slide sends it.
            final rebuilt = await app.api.pqSendRebuilt(previewId: _pq!.previewId);
            if (!mounted) return;
            setState(() {
              _rebuilt = rebuilt;
              _pq = rebuilt.preview;
              _error = null;
            });
            return;
          }
        }
      } else {
        r = await _confirmYec(app);
      }
      setState(() => _result = r);
      await app.refresh();
    } on _NotNow {
      return;
    } on UnusualFeeDeclined {
      return; // the preview stays; nothing was sent
    } catch (e) {
      setState(() {
        _error = messageOf(e);
        _yed = null;
        _yec = null;
        _pq = null;
        _rebuilt = null;
      });
    }
  }

  /// Confirm a YEC preview; a core that finds the proving files missing (the preview did not
  /// say so) gets the sheet once, then the same preview again.
  Future<SendResult> _confirmYec(AppState app) async {
    try {
      return await app.api.sendYecConfirm(previewId: _yec!.previewId);
    } catch (e) {
      if (kindOf(e) != ErrorKind.paramsMissing) rethrow;
      if (!mounted || !await preparePrivateSending(context)) throw _NotNow();
      return app.api.sendYecConfirm(previewId: _yec!.previewId);
    }
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    // D2: no YED where it is not armed
    if (!app.yedArmed) _asset = Asset.yec;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final accent = _asset == Asset.yed ? c.yed : c.yec;
    // D5: under no-deposit a ys1… is paid by Automatic (the private balance) only
    final privateOnly = _asset == Asset.yec && app.noDepositActive && _toPrivate(app);
    if (privateOnly && _from != null && _pq == null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) setState(() => _from = null);
      });
    }
    final hasPreview = _yed != null || _yec != null || _pq != null;
    final private = _asset == Asset.yec && _from == null && _toPrivate(app);
    final sources = app.pqSources;
    // review YEW-REVIEW-3 L5: the chosen source can drop out of the list (spent, a refresh);
    // the dropdown then falls back to Automatic instead of asserting on a missing value
    final listed = _from != null && (_from == privateSource || sources.any((s) => s.address == _from));
    if (_from != null && !listed && _pq == null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _from != null && _from != privateSource && !AppScope.of(context).pqSources.any((s) => s.address == _from)) {
          setState(() => _from = null);
        }
      });
    }
    final b = app.balances;
    if (_result != null) return SendResultView(result: _result!, accent: accent);
    return Scaffold(
      appBar: AppBar(title: const Text('Send')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(20, 8, 20, 32),
          children: [
            if (app.yedArmed) ...[
              SegmentedButton<Asset>(
                key: const Key('asset-toggle'),
                segments: const [
                  ButtonSegment(value: Asset.yed, label: Text('YED')),
                  ButtonSegment(value: Asset.yec, label: Text('YEC')),
                ],
                selected: {_asset},
                onSelectionChanged: hasPreview
                    ? null
                    : (s) => setState(() {
                        _asset = s.first;
                        _error = null;
                        _needYec = false;
                      }),
              ),
              const SizedBox(height: 16),
            ],
            if (app.behindNote.isNotEmpty) Text(app.behindNote, key: const Key('server-behind'), style: t.bodySmall),
            Text(
              _asset == Asset.yed
                  ? '${formatYed(app.balances.yedCents)} YED available'
                  : availableYecLine(b),
              key: const Key('available'),
              style: t.bodyMedium?.copyWith(color: c.pending),
            ),
            if (_asset == Asset.yec) ...[
              const SizedBox(height: 12),
              // keyed by the listed addresses: a changed list rebuilds the field with a listed value
              KeyedSubtree(
                key: ValueKey('from-${sources.map((s) => s.address).join(',')}'),
                child: DropdownButtonFormField<String?>(
                  key: const Key('from'),
                  initialValue: listed ? _from : null,
                  isExpanded: true,
                  decoration: const InputDecoration(labelText: 'From'),
                  items: [
                    DropdownMenuItem<String?>(
                      value: null,
                      child: Text(app.pqActive ? 'Automatic: private, then public, then Falcon' : 'Automatic: private first, then public', overflow: TextOverflow.ellipsis),
                    ),
                    if (b.yecShieldedSpendableZat > 0)
                      DropdownMenuItem<String?>(
                        value: privateSource,
                        enabled: !privateOnly,
                        child: Text(
                          'Private · ${formatYec(b.yecShieldedSpendableZat)} YEC (to a post-quantum address) · ${feeClassOf(null)}',
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    for (final s in sources)
                      DropdownMenuItem<String?>(
                        value: s.address,
                        enabled: !privateOnly,
                        child: Text(
                          '${s.scheme == 3 ? 'Bonsai (test networks only)' : 'Post-quantum ${s.schemeName}'} · ${shorten(s.address, head: 6, tail: 4)} · ${formatYec(s.balanceZat)} YEC · ${feeClassOf(s.scheme)}',
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                  ],
                  onChanged: hasPreview
                      ? null
                      : (v) => setState(() {
                          _from = v;
                          _everything = false;
                          _error = null;
                        }),
                ),
              ),
            ],
            const SizedBox(height: 12),
            TextField(
              key: const Key('address'),
              controller: _address,
              enabled: !hasPreview,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => _reset(),
              decoration: InputDecoration(
                labelText: 'To',
                hintText: _asset == Asset.yed
                    ? 'yb… address'
                    : _from == privateSource
                        ? 'sqf… or sqs… address'
                        : 'ys1…, s…, sqf… or sqs… address',
                suffixIcon: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    IconButton(
                      key: const Key('paste'),
                      tooltip: 'Paste',
                      icon: const Icon(Icons.content_paste_rounded),
                      onPressed: () async {
                        final d = await Clipboard.getData('text/plain');
                        if (d?.text != null) setState(() => _address.text = d!.text!.trim());
                      },
                    ),
                    IconButton(
                      key: const Key('scan'),
                      tooltip: 'Scan',
                      icon: const Icon(Icons.qr_code_scanner_rounded),
                      onPressed: () async {
                        final v = await scanQr(context);
                        if (v != null) setState(() => _address.text = v);
                      },
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('amount'),
              controller: _amount,
              enabled: !hasPreview && !_everything,
              keyboardType: const TextInputType.numberWithOptions(decimal: true),
              onChanged: (_) => _reset(),
              style: t.headlineMedium,
              decoration: InputDecoration(
                labelText: _asset == Asset.yed ? 'Amount in dollars' : 'Amount in YEC',
                prefixText: _asset == Asset.yed ? '\$ ' : null,
                suffixText: _asset == Asset.yed ? 'YED' : 'YEC',
              ),
            ),
            if (private) ...[
              const SizedBox(height: 12),
              MemoField(controller: _memo, enabled: !hasPreview, bytes: _memoBytes, onChanged: _reset),
            ],
            if (_asset == Asset.yec && !private && _from == null)
              SwitchListTile(
                key: const Key('everything'),
                value: _everything,
                onChanged: hasPreview ? null : (v) => setState(() => _everything = v),
                // the YED fee reserve exists only where YED is armed
                title: Text(app.yedArmed ? 'Send everything, including the fee reserve' : 'Send everything'),
                subtitle: app.yedArmed ? const Text('Leaves no YEC to send YED with') : null,
                contentPadding: EdgeInsets.zero,
              ),
            const SizedBox(height: 16),
            if (!hasPreview)
              FilledButton(
                key: const Key('preview'),
                onPressed: _busy || (private && _memoBytes > maxMemoBytes) ? null : _preview,
                style: FilledButton.styleFrom(backgroundColor: accent),
                child: Text(_busy ? 'Building…' : 'Preview'),
              ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              SendErrorCard(message: _error!, needYec: _needYec),
            ],
            if (_yec != null) YecPreviewCard(_yec!),
            if (_yed != null) YedPreviewCard(_yed!),
            if (_rebuilt != null) PqRebuiltNotice(_rebuilt!),
            if (_pq != null) PqSendPreviewCard(_pq!, signaturesLeftAfter: _bonsaiLeftAfter),
            if (hasPreview) ...[
              const SizedBox(height: 16),
              SlideToConfirm(
                // a rebuilt send starts a slider of its own: the first one's slide is used up
                key: _rebuilt != null ? const ValueKey('confirm-rebuilt') : null,
                label: _yed != null
                    ? 'Slide to send ${formatYed(_yed!.totalCents)}'
                    : _rebuilt != null
                    ? 'Slide to send at the new fee of ${formatYec(_pq!.feeZat)} YEC'
                    : 'Slide to send ${formatYec((_pq?.amountZat ?? _yec!.amountZat))} YEC',
                color: accent,
                enabled: _yed == null || _yed!.dryRun.accepted,
                onConfirmed: _confirm,
              ),
              const SizedBox(height: 8),
              TextButton(key: const Key('cancel'), onPressed: _reset, child: const Text('Cancel')),
            ],
          ],
        ),
      ),
    );
  }
}

/// The core's refusal of a send over the post-quantum input limit names a node RPC; the app says
/// what to do in the app instead. Every other text is shown as the core gave it.
String sendErrorText(String core) {
  final m = RegExp(r'^This send needs (\d+) post-quantum inputs, more than the (\d+) one transaction may carry').firstMatch(core);
  if (m == null) return core;
  return 'This send needs ${m[1]} post-quantum coins, more than the ${m[2]} one transaction may carry. Send a smaller amount, or first move part of this address\'s YEC to your own Falcon address in smaller sends.';
}

/// A YEC send that private and public YEC cannot cover (the core's `insufficient-yec: need N zat,
/// have H zat available`), in YEC. Where a post-quantum address holds more than [zat] (Automatic
/// pays only from Falcon, D3), it is named, to be chosen under From; its own fee is the preview's
/// (the core's N carries the public path's fee). Any other text is [sendErrorText]'s.
String yecShortText(String core, List<PqSource> sources, int zat) {
  final m = RegExp(r'^insufficient-yec: need (\d+) zat, have (\d+) zat available').firstMatch(core);
  if (m == null) return sendErrorText(core);
  final need = int.parse(m[1]!);
  final have = int.parse(m[2]!);
  final covering = sources.where((s) => s.balanceZat > zat).toList()..sort((a, b) => b.balanceZat.compareTo(a.balanceZat));
  if (covering.isEmpty) {
    return 'Not enough YEC: this send needs ${formatYec(need)} YEC with its fee, and ${formatYec(have)} YEC is private and public.';
  }
  final s = covering.first;
  final name = switch (s.scheme) { 2 => 'Falcon', 3 => 'Bonsai', _ => 'SLH-DSA' };
  return 'Your private and public YEC (${formatYec(have)} YEC) cannot pay ${formatYec(zat)} YEC. '
      'Your $name address ${shorten(s.address, head: 6, tail: 4)} holds ${formatYec(s.balanceZat)} YEC: choose it under From, and the preview shows its fee.';
}

/// The D5 refusal of a `ys1…` payment the private balance cannot cover.
String noDepositShortText(int privateZat) =>
    'Only your private balance can pay a private address on this network. You have ${formatYec(privateZat)} YEC private.';

/// The fee class of a source row: [scheme] null = the private balance (one proof), 1 SLH-DSA,
/// 2 Falcon, 3 Bonsai (UX plan §4).
String feeClassOf(int? scheme) => switch (scheme) {
  null || 2 => 'low fee',
  3 => 'highest fee, 1 signature of its budget per input',
  _ => 'highest fee, slower signing',
};

/// The "available" line of a YEC send: each group that holds YEC.
String availableYecLine(Balances b) => [
  '${formatYec(b.yecShieldedSpendableZat)} YEC private',
  '${formatYec(b.yecZat)} YEC public',
  if (b.yecPqFalconZat > 0) '${formatYec(b.yecPqFalconZat)} YEC Falcon',
  if (b.yecPqSlhZat > 0) '${formatYec(b.yecPqSlhZat)} YEC SLH-DSA',
  if (b.yecPqBonsaiZat > 0) '${formatYec(b.yecPqBonsaiZat)} YEC Bonsai',
].join(' · ');

/// D3: the Falcon address Automatic pays from when the private and public balances fall short:
/// the largest one holding more than [zat] (the fee comes out of it too), where Falcon is
/// active; null otherwise.
PqSource? automaticFalconSource(AppState app, int zat) {
  if (!app.pqActive || !app.falconActive) return null;
  final falcon = app.pqSources.where((s) => s.scheme == 2 && s.balanceZat > zat).toList()..sort((a, b) => b.balanceZat.compareTo(a.balanceZat));
  return falcon.isEmpty ? null : falcon.first;
}

/// The signatures the Bonsai source of [p] has left after it, one per input (a lower bound), or
/// null for another scheme.
Future<int?> _bonsaiLeft(AppState app, PqSendPreviewInfo p) async {
  final s = app.pqSources.where((s) => s.address == p.from).firstOrNull;
  if (s == null || s.scheme != 3) return null;
  try {
    final k = (await app.api.bonsaiKeys()).where((k) => k.address == p.from).firstOrNull;
    return k == null ? null : (k.signaturesLeft - p.inputs).clamp(0, k.signatureLimit).toInt();
  } catch (_) {
    return null;
  }
}

/// The user closed the proving-files sheet: the preview stays, nothing is sent.
class _NotNow implements Exception {}
