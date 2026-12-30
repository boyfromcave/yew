// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// What a screen renders before a signature is used (plan §3.4: "the preview objects are the
// only thing a screen renders before…"): fee in YEC, change, and for YED the node's dry-run
// verdict, verbatim.
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';
import '../format.dart';
import '../theme.dart';

class PreviewRow extends StatelessWidget {
  const PreviewRow(this.label, this.value, {super.key, this.emphasis = false, this.color});
  final String label;
  final String value;
  final bool emphasis;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(label, style: t.bodyMedium?.copyWith(color: t.bodySmall?.color)),
          const SizedBox(width: 16),
          Expanded(
            child: Text(
              value,
              textAlign: TextAlign.right,
              style: (emphasis ? t.titleMedium : t.bodyMedium)?.copyWith(color: color),
            ),
          ),
        ],
      ),
    );
  }
}

class YecPreviewCard extends StatelessWidget {
  const YecPreviewCard(this.p, {super.key, this.toLabel, this.revealText});
  final YecPreview p;

  /// Shown instead of the address (a move to the wallet's own balance).
  final String? toLabel;

  /// The amber line's text when not a payment (a move to public).
  final String? revealText;

  /// The amber of the reveal line: the YED accent, which reads as a caution, not an error.
  static const Color amber = yedAccent;

  @override
  Widget build(BuildContext context) {
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final private = p.funding == YecFunding.shielded;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            PreviewRow('To', toLabel ?? shorten(p.to, head: 14, tail: 8)),
            PreviewRow('Amount', '${formatYec(p.amountZat)} YEC', emphasis: true, color: c.yec),
            if (p.amountBumped)
              PreviewRow('', toLabel == null ? 'Raised by 1 zat: exactly 0.0001 YEC would look like a YED token' : 'Raised to include change too small to keep public'),
            PreviewRow('From', private ? 'your private balance' : 'your public balance'),
            if (p.memo != null && p.memo!.isNotEmpty) PreviewRow('Message', p.memo!),
            PreviewRow('Fee', '${formatYec(p.feeZat)} YEC'),
            if (p.changeZat > 0) PreviewRow('Change', '${formatYec(p.changeZat)} YEC'),
            if (!private) ...[
              PreviewRow('Inputs', '${p.inputs}'),
              PreviewRow(
                p.usesReserve ? 'Fee reserve' : 'Keeps reserved',
                p.usesReserve ? 'spent (sending everything)' : '${formatYec(p.keepsReservedZat)} YEC for YED fees',
              ),
            ],
            PreviewRow('Expires', 'height ${p.expiryHeight}'),
            if (p.revealsShielded)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Row(
                  key: const Key('reveals'),
                  children: [
                    const Icon(Icons.lock_open_rounded, size: 18, color: amber),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        revealText ?? 'This payment leaves your private balance',
                        style: t.bodyMedium?.copyWith(color: amber, fontWeight: FontWeight.w600),
                      ),
                    ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class YedPreviewCard extends StatelessWidget {
  const YedPreviewCard(this.p, {super.key});
  final YedPreview p;

  @override
  Widget build(BuildContext context) {
    final c = yewColors(context);
    final d = p.dryRun;
    final ok = d.accepted;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            for (final r in p.recipients)
              PreviewRow(shorten(r.address, head: 14, tail: 8), formatYed(r.cents), emphasis: true, color: c.yed),
            if (p.recipients.length > 1) PreviewRow('Total', formatYed(p.totalCents), emphasis: true),
            PreviewRow('YED inputs', '${p.yedInputs} (${p.stage})'),
            if (p.changeCents > 0) PreviewRow('YED change', formatYed(p.changeCents)),
            // rpcversion 8: a YED transfer's network fee is dollars per KB at the attested price
            PreviewRow('Fee', '${formatYec(p.feeZat)} YEC${p.feeUsdCents > 0 ? ' (about ${formatYed(p.feeUsdCents)})' : ''} (${p.yecInputs} YEC input${p.yecInputs == 1 ? '' : 's'})', key: const Key('yed-fee')),
            if (p.yecChangeZat > 0) PreviewRow('YEC change', '${formatYec(p.yecChangeZat)} YEC'),
            PreviewRow('Expires', 'height ${p.expiryHeight}'),
            const Divider(height: 20),
            PreviewRow(
              'Node check before signing',
              ok
                  ? 'verdict ${d.verdict}'
                  : d.verdict == 'ok' && d.burnedCents == 0 && !d.wouldBeRejected
                      ? 'refused: the node does not have one of the coins in a block'
                      : 'refused: verdict ${d.verdict} · burned ${formatYed(d.burnedCents)} · wouldBeRejected ${d.wouldBeRejected}',
              emphasis: true,
              color: ok ? c.yec : c.danger,
            ),
            if (ok) const PreviewRow('', 'The node checks the signed payment when you send it'),
            if (p.yedInputs > 20) const PreviewRow('', 'Many inputs: the fee covers a larger transaction'),
          ],
        ),
      ),
    );
  }
}

/// Above the preview of a send the core signed again (ErrorKind.sendRebuilt): the core's notice
/// (the server's words, that nothing was sent), then the new fee against the first and every
/// amount that changed.
class PqRebuiltNotice extends StatelessWidget {
  const PqRebuiltNotice(this.r, {super.key});
  final PqSendRebuiltInfo r;

  @override
  Widget build(BuildContext context) {
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final p = r.preview;
    return Card(
      key: const Key('pq-rebuilt'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Not sent — confirm the new fee', style: t.titleMedium?.copyWith(color: c.danger)),
            const SizedBox(height: 8),
            Text(r.notice, key: const Key('pq-rebuilt-notice'), style: t.bodySmall),
            const SizedBox(height: 8),
            PreviewRow('Fee', '${formatYec(p.feeZat)} YEC (was ${formatYec(r.firstFeeZat)} YEC)', key: const Key('pq-rebuilt-fee'), color: c.danger, emphasis: true),
            if (p.amountZat != r.firstAmountZat)
              PreviewRow('Amount', '${formatYec(p.amountZat)} YEC (was ${formatYec(r.firstAmountZat)} YEC)', key: const Key('pq-rebuilt-amount'), emphasis: true),
            if (p.changeZat != r.firstChangeZat)
              PreviewRow('Change', '${formatYec(p.changeZat)} YEC (was ${formatYec(r.firstChangeZat)} YEC)', key: const Key('pq-rebuilt-change')),
            if (p.inputs != r.firstInputs) PreviewRow('Coins', '${p.inputs} (was ${r.firstInputs})', key: const Key('pq-rebuilt-coins')),
          ],
        ),
      ),
    );
  }
}

/// The preview of a send from an own post-quantum address (beta2 D-8): the fee is priced on the
/// transaction's size, and a post-quantum spend is large (SLH-DSA ~7.9 KB, FN-DSA-512 ~1.6 KB
/// per input), so the card shows the size and the signing time next to the fee, before the
/// slider. The change goes back to the source address. A Bonsai source shows the signatures its
/// key has left after the send.
class PqSendPreviewCard extends StatelessWidget {
  const PqSendPreviewCard(this.p, {super.key, this.signaturesLeftAfter});
  final PqSendPreviewInfo p;

  /// A Bonsai source: the key's signatures left less one per input (a lower bound: a shared
  /// signature uses fewer).
  final int? signaturesLeftAfter;

  @override
  Widget build(BuildContext context) {
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final slh = p.schemeName.startsWith('SLH');
    // no clock in the browser: the core reports no time rather than 0 (review YEW-REVIEW-3 L5)
    final ms = p.signMillis;
    final signing = ms == null
        ? 'not measured on this device'
        : '${(ms.toInt() / 1000).toStringAsFixed(ms.toInt() < 1000 ? 2 : 1)} s on this device';
    return Card(
      key: const Key('pq-preview'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            PreviewRow('To', shorten(p.to, head: 14, tail: 8)),
            PreviewRow('Amount', '${formatYec(p.amountZat)} YEC', emphasis: true, color: c.yec),
            if (p.amountBumped) const PreviewRow('', 'Raised by 1 zat: exactly 0.0001 YEC would look like a YED token'),
            PreviewRow('From', p.fromPrivate ? 'your private balance' : 'post-quantum ${p.schemeName} · ${shorten(p.from, head: 6, tail: 4)}'),
            PreviewRow('Fee', '${formatYec(p.feeZat)} YEC', key: const Key('pq-fee'), color: p.feeNote != null ? c.danger : null, emphasis: p.feeNote != null),
            // review YEW-REVIEW-3 M1: a fee above the unusual threshold rests on the server's price
            if (p.feeNote != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(p.feeNote!, key: const Key('pq-fee-note'), style: t.bodySmall?.copyWith(color: c.danger)),
              ),
            PreviewRow('Size', '${p.sizeBytes} bytes · ${p.inputs} ${p.fromPrivate ? 'note' : 'input'}${p.inputs == 1 ? '' : 's'}'),
            PreviewRow(p.fromPrivate ? 'Proving' : 'Signing', signing, key: const Key('pq-signing')),
            if (signaturesLeftAfter != null) PreviewRow('Signatures left', 'at least ${signaturesLeftAfter!} after this send', key: const Key('pq-signatures-left')),
            if (p.changeZat > 0) PreviewRow('Change', p.fromPrivate ? '${formatYec(p.changeZat)} YEC back to your private balance' : '${formatYec(p.changeZat)} YEC back to the same address'),
            PreviewRow('Expires', 'height ${p.expiryHeight}'),
            // beta2 D-5: the private -> public notice, in the words of the private -> public send
            if (p.fromPrivate)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Row(
                  key: const Key('reveals'),
                  children: [
                    const Icon(Icons.lock_open_rounded, size: 18, color: YecPreviewCard.amber),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'This payment leaves your private balance',
                        style: t.bodyMedium?.copyWith(color: YecPreviewCard.amber, fontWeight: FontWeight.w600),
                      ),
                    ),
                  ],
                ),
              ),
            if (!p.fromPrivate)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                slh
                    ? 'An SLH-DSA signature is about 7.9 KB per input, so this send is large: its fee is higher than a public send\'s and signing takes longer.'
                    : 'An FN-DSA-512 spend is about 1.6 KB per input (key and signature): the fee is priced on that size.',
                key: const Key('pq-size-note'),
                style: t.bodySmall?.copyWith(color: c.pending),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// A Falcon multisig payment as the core computed it from the transaction (§2.4 rule 2): every
/// coin, recipient, the change, the fee, the expiry and who signed. Until [MultisigDraftInfo.checked]
/// the amounts are only the file's word, and the card says so.
class MultisigDraftCard extends StatelessWidget {
  const MultisigDraftCard({super.key, required this.draft});
  final MultisigDraftInfo draft;

  @override
  Widget build(BuildContext context) {
    final d = draft;
    final unchecked = d.checked ? '' : ' (unchecked)';
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            PreviewRow('From', shorten(d.from, head: 8, tail: 6)),
            for (final i in d.inputs) PreviewRow('Coin', '${formatYec(i.amountZat)} YEC$unchecked · ${shorten(i.outpoint, head: 8, tail: 4)}'),
            for (final o in d.outputs)
              PreviewRow(o.change ? 'Change' : 'Pays', '${formatYec(o.amountZat)} YEC to ${shorten(o.address, head: 8, tail: 6)}', emphasis: !o.change),
            PreviewRow('Fee', '${formatYec(d.feeZat)} YEC$unchecked'),
            PreviewRow('Expiry', d.expiryHeight == 0 ? 'never expires' : 'block ${d.expiryHeight}'),
            PreviewRow('Signed', '${d.signed} of ${d.needed}', key: const Key('ms-signed')),
            for (final s in d.signers) PreviewRow('', shorten(s, head: 8, tail: 6)),
            if (d.invalidSigners.isNotEmpty) PreviewRow('Invalid', d.invalidSigners.map((s) => shorten(s, head: 8, tail: 6)).join(', '), color: Colors.red),
            if (!d.checked)
              const Padding(
                padding: EdgeInsets.only(top: 8),
                child: Text('The amounts of the coins and the fee are the file\'s word until the coins are compared with the chain.', key: Key('ms-unchecked')),
              ),
            for (final n in d.notes) Padding(padding: const EdgeInsets.only(top: 8), child: Text(n)),
            if (d.feeNote != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(d.feeNote!)),
          ],
        ),
      ),
    );
  }
}
