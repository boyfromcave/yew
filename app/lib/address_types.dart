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

  /// The sentence under the ratings.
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
    line: 'Post-quantum. Small spends, low fees. For everyday use.',
    signatureBytes: 666,
    publicKeyBytes: 897,
    rating: AddressRating(lowFees: 3, security: 2, keyCare: 2),
    sentence: 'The smallest and cheapest to spend; your device adds fresh randomness to every signature.',
  ),
  AddressType(
    kind: ReceiveKind.pqSlh,
    name: 'SLH-DSA',
    line: 'Post-quantum, hash-based. The conservative choice for long-term holding. Larger fees, slower signing.',
    signatureBytes: 7856,
    publicKeyBytes: 32,
    rating: AddressRating(lowFees: 1, security: 3, keyCare: 3),
    sentence: 'The most conservative security, resting on hash functions alone, with the largest spends and fees.',
  ),
  AddressType(
    kind: ReceiveKind.pqBonsai,
    name: 'Bonsai',
    line: 'Test networks only. Post-quantum, hash-based, with a signature budget.',
    signatureBytes: 7812,
    publicKeyBytes: 40,
    signatureBudget: 2097152,
    rating: AddressRating(lowFees: 1, security: 2, keyCare: 1),
    sentence: 'As large to spend as SLH-DSA; each key has a budget of about 2 million signatures, kept by a counter in this wallet, so never copy the wallet to a second device.',
  ),
  AddressType(kind: ReceiveKind.multisig, name: 'Shared address', line: 'k of n key holders must sign.'),
  AddressType(kind: ReceiveKind.shielded, name: 'Private', line: 'Sapling. Hidden amounts and addresses.'),
  AddressType(kind: ReceiveKind.transparent, name: 'Legacy', line: 'Transparent. For older wallets and exchanges. Not post-quantum.'),
  AddressType(kind: ReceiveKind.yed, name: 'YED', line: 'Your Yellowback (YED) address.'),
];

AddressType addressTypeOf(ReceiveKind kind) => addressTypes.firstWhere((t) => t.kind == kind);

/// The D5 note of the Private row where Sapling no-deposit has a height.
String saplingNoDepositNote(int height) =>
    'From block $height this address receives only from other private (Sapling) addresses: Sapling-to-Sapling payments are still accepted. Payments from public or post-quantum addresses are refused by the network.';

/// `2097152` as `2,097,152`.
String groupThousands(int n) => n.toString().replaceAllMapped(RegExp(r'\B(?=(\d{3})+$)'), (_) => ',');
