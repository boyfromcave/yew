// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The address types of the Receive picker: the one table of their names, lines, sizes and
// ratings (test/receive_test.dart pins it). Sizes and the Bonsai budget are the published ones:
// ycash-pq-paperwallet docs/address-schemes.md, ycashd doc/pqready.md and doc/pq-bonsai.md.
import 'api/wallet_api.dart';

/// Ratings of a post-quantum address type, each 1 to 3; more is better for the user.
class AddressRating {
  const AddressRating({required this.lowFees, required this.security, required this.keyCare});

  /// Size on the chain, which the fee follows: 3 = the smallest spend. Rated by signature plus
  /// public key, the bytes one spend carries.
  final int lowFees;

  /// How conservative the scheme is: 3 = hash functions alone in a final NIST standard
  /// (SLH-DSA, FIPS 205); 2 = a lattice assumption (Falcon, FIPS 206) or a hash-based design
  /// that is still a draft (Bonsai, ZIP 274).
  final int security;

  /// How little the key asks of its holder: 3 = nothing beyond the recovery phrase; 2 = each
  /// signature needs fresh randomness (Falcon); 1 = a signature budget and a counter that must
  /// stay in one wallet (Bonsai).
  final int keyCare;
}

class AddressType {
  const AddressType({
    required this.kind,
    required this.name,
    required this.line,
    this.signatureBytes,
    this.publicKeyBytes,
    this.signatureBudget,
    this.rating,
    this.sentence,
  });

  final ReceiveKind kind;

  /// The row title.
  final String name;

  /// The one plain line under the title.
  final String line;

  /// The published sizes of a post-quantum scheme; null for the other types.
  final int? signatureBytes;
  final int? publicKeyBytes;

  /// Signatures one key can make (Bonsai, regular mode); null = no practical limit.
  final int? signatureBudget;

  /// Only the single-key post-quantum types are rated.
  final AddressRating? rating;

  /// The sentence under the QR code of the chosen type.
  final String? sentence;
}

/// The label of each rating, in the order shown.
const String ratingFeesLabel = 'Low fees';
const String ratingSecurityLabel = 'Security';
const String ratingKeyCareLabel = 'Easy key care';

/// Shown with the ratings where shared signatures are active.
const String sharedSignatureNote = 'One signature covers all coins of one address, so its size is paid once per address in a payment.';

/// Every type the picker can show. The order is the picker's where post-quantum addresses are active.
const List<AddressType> addressTypes = [
  AddressType(
    kind: ReceiveKind.pqFalcon,
    name: 'Falcon',
    line: 'Quantum-safe. Low fees. For everyday use.',
    signatureBytes: 666,
    publicKeyBytes: 897,
    rating: AddressRating(lowFees: 3, security: 2, keyCare: 2),
    sentence: 'Cheapest to spend. Each signature uses fresh randomness.',
  ),
  AddressType(
    kind: ReceiveKind.pqSlh,
    name: 'SLH-DSA',
    line: 'Quantum-safe. Most cautious. Higher fees.',
    signatureBytes: 7856,
    publicKeyBytes: 32,
    rating: AddressRating(lowFees: 1, security: 3, keyCare: 3),
    sentence: 'Rests on hash functions alone. Largest fees.',
  ),
  AddressType(
    kind: ReceiveKind.pqBonsai,
    name: 'Bonsai',
    line: 'Quantum-safe. Test networks only.',
    signatureBytes: 7812,
    publicKeyBytes: 40,
    signatureBudget: 2097152,
    rating: AddressRating(lowFees: 1, security: 2, keyCare: 1),
    sentence: 'Fees like SLH-DSA. Limited signatures: never copy this wallet to a second device.',
  ),
  AddressType(kind: ReceiveKind.multisig, name: 'Shared address', line: 'Several people must sign.'),
  AddressType(kind: ReceiveKind.shielded, name: 'Private', line: 'Hides amounts and addresses.'),
  AddressType(kind: ReceiveKind.transparent, name: 'Older address', line: 'For older wallets and exchanges.'),
  AddressType(kind: ReceiveKind.yed, name: 'YED', line: 'For YED.'),
];

AddressType addressTypeOf(ReceiveKind kind) => addressTypes.firstWhere((t) => t.kind == kind);

/// The D5 note of the Private row where Sapling no-deposit has a height.
String saplingNoDepositNote(int height) => 'From block $height: receives from private addresses only.';

/// `2097152` as `2,097,152`.
String groupThousands(int n) => n.toString().replaceAllMapped(RegExp(r'\B(?=(\d{3})+$)'), (_) => ',');
