// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Receive: a list of the address types the network supports now (AppState.features), then one QR
// for the chosen type. The top row is the recommended one and the default: Falcon where
// post-quantum addresses are active, else Private (Sapling). A scheduled type is greyed with its
// height and cannot be chosen; a type the network does not have is not listed. YED is listed only
// when the node reports it armed. Bonsai is never listed on mainnet. The post-quantum rows carry
// the ratings of lib/address_types.dart, one short line each; the chosen type's sentence is under
// its QR code. The chosen type is remembered per network.
import 'package:flutter/material.dart';

import '../address_types.dart';
import '../api/wallet_api.dart';
import '../state/app_scope.dart';
import '../theme.dart';
import '../widgets/address_qr.dart';

class ReceiveScreen extends StatefulWidget {
  const ReceiveScreen({super.key, this.kind});

  /// Open on this type when it can be chosen (Mint / Send YED: the YED form).
  final ReceiveKind? kind;

  @override
  State<ReceiveScreen> createState() => _ReceiveScreenState();
}

/// The label of a Bonsai address (§2.3 wording).
const String bonsaiLabel = 'Bonsai (test networks only)';

/// One rating as three dots, [value] of them filled.
class RatingDots extends StatelessWidget {
  const RatingDots({super.key, required this.label, required this.value, required this.color});

  final String label;
  final int value;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      label: '$label: $value of 3',
      child: ExcludeSemantics(
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text('$label ', style: Theme.of(context).textTheme.labelSmall),
            for (var i = 1; i <= 3; i++) Icon(i <= value ? Icons.circle : Icons.circle_outlined, size: 10, color: color),
          ],
        ),
      ),
    );
  }
}

/// A row of the picker: a type that can be chosen (its address in [address]) or a scheduled one.
class _Row {
  const _Row(this.type, {this.address, this.scheduledFrom, this.title});

  final AddressType type;
  final String? address;

  /// Not null: the type is scheduled from this block and cannot be chosen.
  final int? scheduledFrom;
  final String? title;

  ReceiveKind get kind => type.kind;
  bool get selectable => scheduledFrom == null;
}

class _ReceiveScreenState extends State<ReceiveScreen> {
  ReceiveKind? _kind;
  AddressPair? _bonsai;
  BonsaiKeyInfo? _bonsaiKey;
  AddressPair? _shared;
  String _sharedTitle = '';

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _loadBeta7());
  }

  /// The Bonsai address only where Bonsai is in use and the network is not mainnet, with its
  /// key's signature count; the shared address only once its account file was saved.
  Future<void> _loadBeta7() async {
    final app = AppScope.read(context);
    AddressPair? bonsai;
    BonsaiKeyInfo? bonsaiKey;
    AddressPair? shared;
    var title = '';
    try {
      if (app.settings.network != NetworkId.mainnet && app.features?.bonsai.state == FeatureState.active) {
        bonsai = await app.api.receiveAddress(kind: ReceiveKind.pqBonsai, fresh: false);
        for (final k in await app.api.bonsaiKeys()) {
          if (k.address == bonsai.address) bonsaiKey = k;
        }
      }
      final saved = (await app.api.multisigAccounts()).where((a) => a.saved && a.address.isNotEmpty).toList();
      if (saved.isNotEmpty) {
        final a = saved.last;
        title = 'Shared address (${a.k} of ${a.n})';
        shared = AddressPair(ye: '', s: '', path: '${a.k} of the ${a.n} key holders must sign', coveredBySeed: false, address: a.address, kind: ReceiveKind.multisig);
      }
    } catch (_) {
      // a locked wallet or an older store: the rows stay hidden
    }
    if (!mounted) return;
    setState(() {
      _bonsai = bonsai;
      _bonsaiKey = bonsaiKey;
      _shared = shared;
      _sharedTitle = title;
    });
  }

  /// The rows for the network's features, the recommended one first.
  List<_Row> _rows(BuildContext context) {
    final app = AppScope.of(context);
    final f = app.features;
    final mainnet = app.settings.network == NetworkId.mainnet;
    _Row? pq(ReceiveKind kind, FeatureInfo? info, String? address) {
      final type = addressTypeOf(kind);
      if (info?.state == FeatureState.active && address != null) return _Row(type, address: address);
      if (info?.state == FeatureState.scheduled && info?.height != null) return _Row(type, scheduledFrom: info!.height!.toInt());
      return null;
    }

    final postQuantum = <_Row?>[
      pq(ReceiveKind.pqFalcon, f?.falcon, app.receivePqFalcon?.address),
      pq(ReceiveKind.pqSlh, f?.slhDsa, app.receivePqSlh?.address),
      if (!mainnet) pq(ReceiveKind.pqBonsai, f?.bonsai, _bonsai?.address),
      if (_shared != null) _Row(addressTypeOf(ReceiveKind.multisig), address: _shared!.address, title: _sharedTitle),
    ].whereType<_Row>().toList();
    final a = app.receive;
    final z = app.receivePrivate;
    final older = <_Row>[
      if (z != null) _Row(addressTypeOf(ReceiveKind.shielded), address: z.address),
      if (a != null) _Row(addressTypeOf(ReceiveKind.transparent), address: a.s),
      if (a != null && app.yedArmed) _Row(addressTypeOf(ReceiveKind.yed), address: a.ye),
    ];
    return app.pqActive ? [...postQuantum, ...older] : [...older, ...postQuantum];
  }

  ReceiveKind? _named(String? name) {
    for (final k in ReceiveKind.values) {
      if (k.name == name) return k;
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final a = app.receive;
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final rows = _rows(context);
    final selectable = rows.where((r) => r.selectable).toList();
    final recommended = selectable.isEmpty ? null : selectable.first.kind;
    bool can(ReceiveKind? k) => k != null && selectable.any((r) => r.kind == k);
    final remembered = _named(app.settings.receiveKinds[app.settings.network.name]);
    final kind = can(_kind) ? _kind : can(widget.kind) ? widget.kind : can(remembered) ? remembered : recommended;
    final chosen = kind == null ? null : selectable.firstWhere((r) => r.kind == kind);
    final data = chosen?.address;
    final private = kind == ReceiveKind.shielded;
    final pq = kind == ReceiveKind.pqFalcon || kind == ReceiveKind.pqSlh;
    final f = app.features;
    final pqSoon = f != null && f.pqAddresses.state == FeatureState.scheduled && f.pqAddresses.height != null;
    return Scaffold(
      appBar: AppBar(title: const Text('Receive')),
      body: SafeArea(
        child: a == null
            ? const Center(child: CircularProgressIndicator())
            : SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Column(
                      key: const Key('receive-picker'),
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        for (final r in rows) _rowCard(context, r, selected: r.kind == kind, recommended: r.kind == recommended),
                      ],
                    ),
                    if (pqSoon) ...[
                      const SizedBox(height: 8),
                      Text('Post-quantum addresses from block ${f.pqAddresses.height}', key: const Key('pq-scheduled-note'), textAlign: TextAlign.center, style: t.bodySmall),
                    ],
                    if (f?.sharedSignatures.state == FeatureState.active && rows.any((r) => r.type.rating != null)) ...[
                      const SizedBox(height: 8),
                      Text(sharedSignatureNote, key: const Key('shared-signature-note'), textAlign: TextAlign.center, style: t.bodySmall),
                    ],
                    const SizedBox(height: 20),
                    if (data != null && kind != null)
                      AddressQr(
                        data: data,
                        caption: switch (kind) {
                          ReceiveKind.shielded => 'Send YEC here privately. The amount and any message are hidden on the chain.',
                          ReceiveKind.transparent => 'Your public Ycash address, for any Ycash wallet (YecWallet, Ywallet).',
                          ReceiveKind.yed => a.ye.length == 53
                              ? 'Send YED here: your post-quantum (Falcon) YED address. YED only: send YEC to your public address.'
                              : 'Send YED or YEC here: the same key as your public address. A vault-owner address (53 characters) is never a receive address.',
                          ReceiveKind.pqFalcon =>
                            'Send YEC here: your post-quantum FN-DSA-512 (Falcon) address. YEC only, public on the chain. Each spend from it carries about 1.6 KB (key and signature).',
                          ReceiveKind.pqSlh =>
                            'Send YEC here: your post-quantum SLH-DSA address. YEC only, public on the chain. Spending from it signs with a ~7.9 KB signature, so its fees are the largest and signing is slower.',
                          ReceiveKind.pqBonsai => '$bonsaiLabel. Send YEC here: YEC only, public on the chain. Each Bonsai key can make a limited number of signatures.',
                          ReceiveKind.multisig => '$_sharedTitle. YEC only, public on the chain: ${_shared?.path ?? ''} to spend it.',
                        },
                      ),
                    if (chosen?.type.sentence case final sentence?) ...[
                      const SizedBox(height: 8),
                      Text(sentence, key: Key('rating-${kind!.name}-sentence'), textAlign: TextAlign.center, style: t.bodySmall),
                    ],
                    if (pq || kind == ReceiveKind.pqBonsai || kind == ReceiveKind.multisig) ...[
                      const SizedBox(height: 12),
                      Text(
                        'Not for mining payouts: a mining reward paid here can only be moved by shielding it at the exact amount after 101 confirmations. Pay mining rewards to a ycashd or yewd wallet address instead.',
                        key: const Key('pq-mining-warning'),
                        textAlign: TextAlign.center,
                        style: t.bodySmall?.copyWith(color: c.danger),
                      ),
                    ],
                    const SizedBox(height: 16),
                    if (!private && kind != null)
                      Text(
                        switch (kind) {
                          ReceiveKind.pqFalcon => app.receivePqFalcon?.path ?? '',
                          ReceiveKind.pqSlh => app.receivePqSlh?.path ?? '',
                          ReceiveKind.pqBonsai => _bonsai?.path ?? '',
                          ReceiveKind.multisig => _sharedTitle,
                          _ => a.path,
                        },
                        textAlign: TextAlign.center,
                        style: t.bodySmall?.copyWith(color: c.pending),
                      ),
                    const SizedBox(height: 16),
                    if (kind != null && kind != ReceiveKind.multisig)
                      Center(
                        child: TextButton.icon(
                          key: const Key('new-address'),
                          onPressed: private ? app.newPrivateAddress : app.newReceiveAddress,
                          icon: const Icon(Icons.refresh_rounded),
                          label: Text(private ? 'New private address' : 'New address'),
                        ),
                      ),
                    const SizedBox(height: 8),
                    Text(
                      private
                          ? 'Every private address reaches the same private balance, and they cannot be linked to each other.'
                          : 'Everything received here is public on the chain. A new address for each payer keeps them from being linked.',
                      textAlign: TextAlign.center,
                      style: t.bodySmall,
                    ),
                  ],
                ),
              ),
      ),
    );
  }

  /// The first characters of an address, as its prefix (`sqf…`).
  String _prefix(_Row r) {
    final address = r.address;
    if (address == null || address.length < 3) return '';
    return switch (r.kind) {
      ReceiveKind.pqFalcon || ReceiveKind.pqSlh || ReceiveKind.pqBonsai || ReceiveKind.multisig => ' · ${address.substring(0, 3)}…',
      _ => '',
    };
  }

  Widget _rowCard(BuildContext context, _Row r, {required bool selected, required bool recommended}) {
    final app = AppScope.of(context);
    final c = yewColors(context);
    final t = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;
    final type = r.type;
    final grey = !r.selectable;
    final ink = grey ? c.pending : null;
    final noDeposit = app.features?.saplingNoDeposit;
    final rating = type.rating;
    final budget = type.signatureBudget;
    final left = _bonsaiKey?.signaturesLeft.toInt() ?? budget;
    final limit = _bonsaiKey?.signatureLimit.toInt() ?? budget;
    return Card(
      key: Key('receive-row-${r.kind.name}'),
      margin: const EdgeInsets.symmetric(vertical: 4),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: selected ? scheme.primary : scheme.outlineVariant, width: selected ? 2 : 1),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(12),
        onTap: grey
            ? null
            : () {
                setState(() => _kind = r.kind);
                app.rememberReceiveKind(r.kind);
              },
        child: Padding(
          padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(selected ? Icons.radio_button_checked : Icons.radio_button_unchecked, size: 18, color: grey ? c.pending : scheme.primary),
                  const SizedBox(width: 8),
                  Expanded(child: Text('${r.title ?? type.name}${_prefix(r)}', style: t.titleSmall?.copyWith(color: ink))),
                  if (recommended) Chip(key: const Key('receive-recommended'), label: const Text('Recommended'), visualDensity: VisualDensity.compact, padding: EdgeInsets.zero),
                  if (grey) Text('from block ${r.scheduledFrom}', key: Key('receive-scheduled-${r.kind.name}'), style: t.labelSmall?.copyWith(color: c.pending)),
                ],
              ),
              const SizedBox(height: 4),
              Text(r.kind == ReceiveKind.multisig ? '${_shared?.path ?? type.line}.' : type.line, style: t.bodySmall?.copyWith(color: ink)),
              if (rating != null) ...[
                const SizedBox(height: 6),
                Wrap(
                  spacing: 12,
                  runSpacing: 4,
                  children: [
                    RatingDots(key: Key('rating-${r.kind.name}-fees'), label: ratingFeesLabel, value: rating.lowFees, color: grey ? c.pending : scheme.primary),
                    RatingDots(key: Key('rating-${r.kind.name}-security'), label: ratingSecurityLabel, value: rating.security, color: grey ? c.pending : scheme.primary),
                    RatingDots(key: Key('rating-${r.kind.name}-keycare'), label: ratingKeyCareLabel, value: rating.keyCare, color: grey ? c.pending : scheme.primary),
                  ],
                ),
              ],
              // the signatures left only when few are (under 10 %)
              if (r.kind == ReceiveKind.pqBonsai && r.selectable && left != null && limit != null && left * 10 < limit) ...[
                const SizedBox(height: 4),
                Text(
                  'Few signatures left (${groupThousands(left)}). Use a new address.',
                  key: const Key('bonsai-low'),
                  style: t.bodySmall?.copyWith(color: c.danger),
                ),
              ],
              if (r.kind == ReceiveKind.shielded && noDeposit != null && noDeposit.state != FeatureState.off && noDeposit.height != null) ...[
                const SizedBox(height: 4),
                Text(saplingNoDepositNote(noDeposit.height!.toInt()), key: const Key('sapling-no-deposit-note'), style: t.bodySmall?.copyWith(color: c.danger)),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
