// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Where the YEC sits, in plain words (Home): one line per place that holds a balance. The
// post-quantum schemes are one place, "Quantum-safe"; the scheme names are on the details screen.
import 'package:flutter/material.dart';

import '../api/wallet_api.dart';

enum BalancePlace { quantumSafe, shared, private, older }

class PlaceAmount {
  const PlaceAmount(this.place, this.zat);
  final BalancePlace place;
  final int zat;
}

String placeName(BalancePlace p) => switch (p) {
  BalancePlace.quantumSafe => 'Quantum-safe',
  BalancePlace.shared => 'Shared',
  BalancePlace.private => 'Private',
  BalancePlace.older => 'Older address',
};

IconData placeIcon(BalancePlace p) => switch (p) {
  BalancePlace.quantumSafe => Icons.shield_outlined,
  BalancePlace.shared => Icons.groups_outlined,
  BalancePlace.private => Icons.lock_rounded,
  BalancePlace.older => Icons.history_rounded,
};

/// The places that hold YEC, in Home order; a place at 0 is left out. [publicZat] is the
/// transparent (ECC) YEC, the fee reserve included.
List<PlaceAmount> balancePlaces(Balances b, {required int publicZat}) => [
  PlaceAmount(BalancePlace.quantumSafe, b.yecPqZat),
  PlaceAmount(BalancePlace.shared, b.yecMultisigZat),
  PlaceAmount(BalancePlace.private, b.yecShieldedZat),
  PlaceAmount(BalancePlace.older, publicZat),
].where((p) => p.zat > 0).toList();

/// The fewest signatures left of any Bonsai key, as (left, limit), when under half of its limit
/// (the lead architect's guidance, 2026-12-30); null otherwise.
(int, int)? bonsaiLow(List<BonsaiKeyInfo> keys) {
  (int, int)? low;
  for (final k in keys) {
    final left = k.signaturesLeft.toInt();
    final limit = k.signatureLimit.toInt();
    if (left * 2 < limit && (low == null || left < low.$1)) low = (left, limit);
  }
  return low;
}
