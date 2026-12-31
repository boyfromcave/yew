// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// A fake WalletApi for the widget tests (plan §6.2 "Flutter widget tests with a mocked
// bridge"): scripted answers, recorded calls, no core.
import 'dart:async';
import 'dart:typed_data' show Uint32List;
import 'dart:ui' show Size;

import 'package:flutter_test/flutter_test.dart';

import 'package:yew_app/api/wallet_api.dart';
import 'package:yew_app/app.dart';
import 'package:yew_app/state/app_state.dart';
import 'package:yew_app/state/secrets.dart';

const fakeYe = 'yr1qkfcjyqz9y4d3qz9v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8';
const fakeS = 'smV6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v';
/// A regtest post-quantum vault-owner address (53 characters, rpcversion 7).
const fakeOwnerPq = 'yrPq8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8vOwn';
/// Regtest D-9 post-quantum plain-YEC addresses of the receive key (53 characters).
const fakePqFalcon = 'rqfPqFalcon8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8y';
const fakePqSlh = 'rqsPqSlh8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6yy';
const fakeZ = 'yregtestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfake';
const fakeZ2 = 'yregtestsapling1zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzsecond';
/// A regtest Bonsai address (scheme 3) and a Falcon multisig address, 53 characters.
const fakeBonsai = 'rqbBonsai8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y';
const fakeMultisig = 'rqkShared8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y';
const fakeCosigner = 'rqfCosigner6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y';
const fakeCosigner2 = 'rqfCosignerTwo8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8v6y8vy';
const fakeCheckCode = 'JJ02-AGP9-QXWA-14WD-SXEP';
const multisigSaveFirst = 'Save the account file. Your recovery phrase alone cannot restore this address.';

FeatureInfo feature(String name, FeatureState state, [int? height]) => FeatureInfo(name: name, state: state, height: height);

/// Every feature off (no network has a first-use height in this build).
final PqFeatures featuresOff = PqFeatures(
  nextHeight: 485,
  sharedSignatures: feature('sharedsignatures', FeatureState.off),
  multisig: feature('multisig', FeatureState.off),
  bonsai: feature('bonsai', FeatureState.off),
);

/// Both features in use at the next block (a fast-testnet or regtest node past the height).
final PqFeatures featuresOn = PqFeatures(
  nextHeight: 485,
  sharedSignatures: feature('sharedsignatures', FeatureState.active, 400),
  multisig: feature('multisig', FeatureState.active, 400),
  bonsai: feature('bonsai', FeatureState.active, 400),
);

/// The network features of a fixture network at [next] (the block after the last sync).
NetworkFeatures networkFeaturesOf({
  int next = 485,
  FeatureInfo? pq,
  FeatureInfo? falcon,
  FeatureInfo? slhDsa,
  FeatureInfo? bonsai,
  FeatureInfo? multisig,
  FeatureInfo? sharedSignatures,
  FeatureInfo? saplingNoDeposit,
  FeatureInfo? vault,
  bool yedArmed = false,
}) => NetworkFeatures(
  nextHeight: next,
  pqAddresses: pq ?? feature('pqaddresses', FeatureState.off),
  falcon: falcon ?? pq ?? feature('falcon', FeatureState.off),
  slhDsa: slhDsa ?? pq ?? feature('slhdsa', FeatureState.off),
  bonsai: bonsai ?? feature('bonsai', FeatureState.off),
  multisig: multisig ?? feature('multisig', FeatureState.off),
  sharedSignatures: sharedSignatures ?? feature('sharedsignatures', FeatureState.off),
  saplingNoDeposit: saplingNoDeposit ?? feature('saplingnodeposit', FeatureState.off),
  coinbaseStep1: feature('coinbasestep1', FeatureState.off),
  coinbaseStep2: feature('coinbasestep2', FeatureState.off),
  vault: vault ?? feature('vault', FeatureState.off),
  yedArmed: yedArmed,
);

/// Mainnet at beta7: Sapling and legacy only; Bonsai never.
final NetworkFeatures mainnetFeatures = networkFeaturesOf(next: 3100950, bonsai: feature('bonsai', FeatureState.unavailable));

/// The fast testnet at [next]: PQREADY and Vault 510,400, no-deposit 536,224, Bonsai, multisig
/// and shared signatures 543,210; YED not armed.
NetworkFeatures fastTestnetFeatures(int next) {
  FeatureInfo at(String name, int height) => feature(name, next >= height ? FeatureState.active : FeatureState.scheduled, height);
  return networkFeaturesOf(
    next: next,
    pq: at('pqaddresses', 510400),
    bonsai: at('bonsai', 543210),
    multisig: at('multisig', 543210),
    sharedSignatures: at('sharedsignatures', 543210),
    saplingNoDeposit: at('saplingnodeposit', 536224),
    vault: at('vault', 510400),
  );
}

const fakeWords = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

class FakeWalletApi implements WalletApi {
  bool unlockedFlag = false;
  final List<String> calls = [];
  Balances balancesAnswer = const Balances(
    yecZat: 150000000,
    yecReservedZat: 105000,
    yecPendingZat: 0,
    yedCents: 5000,
    yedPendingCents: 0,
    priceMicroUsd: 520000,
    heldCount: 0,
    syncHeight: 484,
    yedSendMinZat: 21000, yecShieldedZat: 0, yecShieldedSpendableZat: 0, yecShieldedPendingZat: 0, shieldedScannedHeight: 0, shieldedSendable: false,
    yecPqZat: 0,
    yecPqSlhZat: 0, yecPqFalconZat: 0, yecStagedForMintZat: 0, yecPqBonsaiZat: 0, yecMultisigZat: 0, yecPqTotalZat: 0, pqCoins: [],
  );
  List<HistoryItem> historyAnswer = const [];
  Object? yedPreviewError;
  Object? yedConfirmError;
  Object? yecPreviewError;
  DryRun dryRun = const DryRun(valid: false, verdict: 'ok', burnedCents: 0, wouldBeRejected: false, yedInCents: 5000, yedOutCents: 5000, accepted: true);
  AddressPair address = const AddressPair(ye: fakeYe, s: fakeS, path: "m/44'/347'/0'/0/0", coveredBySeed: true, address: fakeS, kind: ReceiveKind.transparent);
  int fresh = 0;

  // ---- S3: private (shielded) answers, scripted.
  AddressPair privateAddress = const AddressPair(ye: '', s: '', path: "m/32'/347'/0'", coveredBySeed: true, address: fakeZ, kind: ReceiveKind.shielded);
  int freshPrivate = 0;
  YecFunding yecFunding = YecFunding.transparent;
  bool revealsShielded = false;
  bool paramsNeeded = false;
  Object? yecConfirmError;
  List<ParamsProgress> paramsEvents = const [
    ParamsProgress(file: 'sapling-spend.params', doneBytes: 25000000, totalBytes: 51551256, finished: false, error: ''),
    ParamsProgress(file: 'sapling-output.params', doneBytes: 51551256, totalBytes: 51551256, finished: true, error: ''),
  ];
  Object? paramsError;
  StreamController<ParamsProgress>? paramsController;

  /// When set, `syncNow` streams from it (a test drives the private-scan states).
  StreamController<SyncEvent>? syncController;

  // ---- W4: the two-step table and the vaults, scripted.
  List<MintStatus> mintsAnswer = [];
  List<VaultSummary> vaultsAnswer = const [];
  List<ClaimableItem> claimableAnswer = const [];
  Object? mintEstimateError;
  /// When set, a private-source preview / mint start without the go-ahead refuses with
  /// ErrorKind.noteLookupNeeded and this text.
  String? noteLookupText;
  /// When set, a YEC preview / move preview without the go-ahead refuses with
  /// ErrorKind.addressLinkingNeeded and this text (beta2 D-5).
  String? linkingText;
  Object? mintStartError;
  Object? mintFinishError;
  Object? mintSweepError;
  Object? redeemError;
  Object? redeemConfirmError;
  String payee = fakeS;
  Object? claimableError;
  Object? claimError;
  // The vault upgrade: claim intents and their release.
  List<ClaimIntent> intentsAnswer = const [];
  Object? releaseError;
  int tip = 484;
  bool armed = true;

  /// The mint gate (H-1, H-5); `null` = open with every regtest class.
  MintAvailability? availability;
  Object? availabilityError;

  /// "Now" for the deadline dates the fake reports (fixed so the texts are stable).
  static const int nowSecs = 1790000000;

  MintStatus mintRow({required int id, required String state, String kind = 'mint', int cents = 2500, int tip = 484, int refHeight = 480, String vaultTxid = ''}) {
    final expiry = refHeight + 40;
    final open = tip + 1 + 3 <= expiry;
    return MintStatus(
      mintId: id,
      kind: kind,
      state: state,
      createdHeight: refHeight + 2,
      cents: cents,
      lockBlocks: 48,
      termClass: 'A',
      refHeight: refHeight,
      lockHeight: refHeight + 48,
      claimHeight: refHeight + 68,
      expiryHeight: expiry,
      collateralZat: 950000000,
      feeZat: 1000,
      attestFeeZat: 0,
      residualZat: 0,
      payee: payee,
      attestPayee: '',
      bundleSeqs: '0,1,2',
      carrierTxid: 'ca' * 32,
      mainTxid: state == 'MAIN_SENT' || state == 'DONE' ? 'ma' * 32 : '',
      sweepTxid: state == 'SWEEP_SENT' || state == 'SWEPT' ? '5e' * 32 : '',
      vaultTxid: vaultTxid,
      tip: tip,
      inProgress: state == 'CARRIER_SENT' || state == 'CARRIER_CONFIRMED' || state == 'MAIN_SENT',
      windowOpen: open,
      blocksLeft: open ? expiry - (tip + 4) : 0,
      canFinish: state == 'CARRIER_CONFIRMED' && open,
      canSweep: state == 'LAPSED',
      note: '',
    );
  }

  // In-term claims (rpcversion 6): the core's semantics — redeemable from the block after the mint,
  // the early-redeem fee (class A 5 %) before lockHeight, the warning within 25 % above underwaterAt.
  VaultSummary vault({required String txid, String status = 'ACTIVE', int cents = 2500, int lockHeight = 528, int tip = 484, bool underwater = false, String voidReason = '', int grace = 20, int claimPrice = 520000, int cancelCount = 0, int cancelQuietUntil = 0, int heldResiduals = 0}) => VaultSummary(
    vaultTxid: txid,
    status: status,
    ownerAddress: fakeOwnerPq,
    termClass: 'A',
    cents: cents,
    collateralZat: 950000000,
    lockHeight: lockHeight,
    claimHeight: lockHeight + grace,
    mintHeight: 482,
    tip: tip,
    open: status == 'ACTIVE' || status == 'VOID',
    redeemable: status == 'ACTIVE' && tip >= 483,
    blocksUntilRedeem: 483 > tip ? 483 - tip : 0,
    blocksUntilTermEnd: lockHeight > tip ? lockHeight - tip : 0,
    earlyRedeem: status == 'ACTIVE' && tip + 1 < lockHeight,
    // rpcversion 8 (IT-9′): 5 % of the debt, in dollars exactly, in YEC at the vault's pMint
    earlyRedeemFeeZat: status == 'ACTIVE' && tip + 1 < lockHeight ? 47500000 : 0,
    earlyRedeemFeeUsdCents: status == 'ACTIVE' && tip + 1 < lockHeight ? cents * 500 ~/ 10000 : 0,
    earlyRedeemFeeBps: 500,
    pMintMicroUsd: 520000,
    protocolFeeCents: status == 'ACTIVE' ? 100 : 0,
    protocolFeeZat: status == 'ACTIVE' ? 50000000 : 0,
    inTermClaims: true,
    claimThresholdBps: 12500,
    claimPriceMicroUsd: claimPrice,
    nearThreshold: status == 'ACTIVE' && !underwater && claimPrice * 10000 < 400000 * 12500,
    releasable: status == 'VOID',
    claimable: underwater,
    underwaterAtMicroUsd: 400000,
    underwater: underwater,
    closeHeight: status == 'CLOSED' || status == 'CLAIMED' ? 530 : 0,
    closingTxid: status == 'CLOSED' || status == 'CLAIMED' ? 'c1' * 32 : '',
    voidReason: voidReason,
    lockTimeSecs: nowSecs + (lockHeight - tip) * 75,
    claimTimeSecs: nowSecs + (lockHeight + grace - tip) * 75,
    blocksUntilClaim: lockHeight + grace > tip ? lockHeight + grace - tip : 0,
    renewable: status == 'ACTIVE' && tip >= lockHeight,
    renewLockBlocks: 48,
    claimWarning: status == 'ACTIVE' && (underwater || claimPrice * 10000 < 400000 * 12500),
    claimOpen: status == 'ACTIVE',
    claiming: status == 'CLAIMING',
    reopened: status == 'REOPENED',
    // The per-vault cancel limit (CAN-2, CAN-3), the core's semantics: one more co-signer per recent
    // cancel (at most 3 on regtest), the leftover held while inside the quiet period or claimable.
    cancelCount: cancelCount,
    cancelsRequired: (cancelQuietUntil > tip + 1 ? cancelCount + 1 : 1).clamp(1, 3),
    cancelQuietUntil: cancelQuietUntil,
    blocksUntilQuietEnd: cancelQuietUntil > tip + 1 ? cancelQuietUntil - (tip + 1) : 0,
    heldResiduals: heldResiduals,
    heldReason: heldResiduals == 0 || status == 'CLOSED' || status == 'CLAIMED'
        ? ''
        : cancelQuietUntil > tip + 1
            ? 'held after a cancelled claim until height $cancelQuietUntil (the quiet period), and after that only while the vault cannot be claimed; redeeming the vault releases it'
            : underwater
                ? 'held while the vault can be claimed; it is released once the vault cannot be claimed, or once the vault is closed (redeem it)'
                : '',
  );

  ClaimIntent intent({required String txid, String role = 'claimant', String state = 'PENDING', int height = 480, int delay = 10, int tip = 484, int valueZat = 937499000, bool pqMove = false, String heldReason = '', int refundCents = 0, String refundAddress = '', bool refundOwn = false}) {
    final release = height == 0 ? 0 : height + delay;
    return ClaimIntent(
      intent: '$txid:0',
      vaultTxid: 'va' * 32,
      role: role,
      valueZat: valueZat,
      state: state,
      height: height,
      releaseHeight: release,
      blocksUntilRelease: release == 0 ? 0 : (release - (tip + 1)).clamp(0, 1 << 30),
      releasable: pqMove || (state == 'PENDING' && height > 0 && release <= tip + 1 && heldReason.isEmpty),
      pqMove: pqMove,
      cancelled: state == 'CANCELLED',
      refundCents: refundCents,
      refundAddress: refundAddress,
      refundOwn: refundOwn,
      releaseTimeSecs: nowSecs + (release - tip) * 75,
      held: heldReason.isNotEmpty,
      heldReason: heldReason,
      spendTxid: '',
      note: '',
    );
  }

  @override
  Future<MintAvailability> mintAvailability() async {
    calls.add('mintAvailability');
    if (availabilityError != null) throw availabilityError!;
    return availability ??
        const MintAvailability(allowed: true, reason: '', mintRequiresArmed: false, armed: true, attestStatus: 'ARMED', mintableClasses: ['A', 'B', 'C'], enabledClasses: ['A', 'B', 'C'], halts: []);
  }

  void _set(MintStatus m) {
    final i = mintsAnswer.indexWhere((x) => x.mintId == m.mintId);
    if (i < 0) {
      mintsAnswer.add(m);
    } else {
      mintsAnswer[i] = m;
    }
  }

  @override
  Future<MintEstimate> mintEstimate({required int cents, required int lockBlocks, String from = ''}) async {
    calls.add(from.isEmpty ? 'mintEstimate $cents $lockBlocks' : 'mintEstimate $cents $lockBlocks from $from');
    if (mintEstimateError != null) throw mintEstimateError!;
    final klass = lockBlocks <= 96 ? 'A' : (lockBlocks <= 144 ? 'B' : 'C');
    final collateral = cents * 19000 * 2 ~/ 1; // 1 YED = $1, $0.52/YEC, 200 %
    final total = collateral + 10000 + 10000 + 2000 + 1000;
    // As the core: the source's own balance (the private balance's spendable YEC for 'private').
    final available = from == 'private' ? balancesAnswer.yecShieldedSpendableZat : balancesAnswer.yecZat + balancesAnswer.yecReservedZat;
    return MintEstimate(
      cents: cents,
      lockBlocks: lockBlocks,
      termClass: klass,
      refHeight: tip - 4,
      lockHeight: tip - 4 + lockBlocks,
      claimHeight: tip - 4 + lockBlocks + 20,
      expiryHeight: tip - 4 + 40,
      requiredZat: collateral - 500,
      collateralZat: collateral,
      feeZat: 1000,
      protocolFeeCents: 100,
      attestFeeZat: 0,
      payee: payee,
      carrierZat: 10000,
      tokenZat: 10000,
      networkFeeZat: 2000,
      maxMintCents: 10000000,
      totalZat: total,
      availableZat: available,
      affordable: available >= total,
      pMintMicroUsd: 520000,
      armed: armed,
      bundleSeqs: Uint32List.fromList([0, 1, 2]),
      from: from,
      carrierFeeZat: from.isEmpty ? 1000 : 18000,
    );
  }

  @override
  Future<MintStatus> mintStart({required int cents, required int lockBlocks, required MintTerms confirmed}) async {
    calls.add('mintStart $cents $lockBlocks');
    calls.add('mintStart confirmed ${confirmed.collateralZat} ${confirmed.feeZat} ${confirmed.payee} ${confirmed.termClass}');
    if (confirmed.from.isNotEmpty) calls.add('mintStart from ${confirmed.from} carrier ${confirmed.carrierFeeZat}');
    if (confirmed.allowNoteLookup) calls.add('mintStart lookup');
    if (noteLookupText != null && confirmed.from == 'private' && !confirmed.allowNoteLookup) {
      throw YewError(kind: ErrorKind.noteLookupNeeded, message: noteLookupText!);
    }
    if (mintStartError != null) throw mintStartError!;
    final m = mintRow(id: mintsAnswer.length + 1, state: 'CARRIER_SENT', cents: cents, tip: tip, refHeight: tip - 4);
    _set(m);
    return m;
  }

  @override
  Future<MintStatus> mintStatus({required int mintId}) async => mintsAnswer.firstWhere((m) => m.mintId == mintId);

  @override
  Future<List<MintStatus>> mints() async => List.of(mintsAnswer);

  @override
  Future<void> resetFeeReference() async => calls.add('resetFeeReference');

  @override
  Future<MintStatus> mintFinish({required int mintId, String? acceptUnusualFee}) async {
    calls.add(acceptUnusualFee == null ? 'mintFinish $mintId' : 'mintFinish $mintId $acceptUnusualFee');
    if (mintFinishError != null && acceptUnusualFee == null) throw mintFinishError!;
    final old = mintsAnswer.firstWhere((m) => m.mintId == mintId);
    final m = mintRow(id: mintId, state: 'MAIN_SENT', kind: old.kind, cents: old.cents, tip: old.tip, refHeight: old.refHeight, vaultTxid: old.vaultTxid);
    _set(m);
    return m;
  }

  @override
  Future<MintStatus> mintSweep({required int mintId}) async {
    calls.add('mintSweep $mintId');
    if (mintSweepError != null) throw mintSweepError!;
    final old = mintsAnswer.firstWhere((m) => m.mintId == mintId);
    final m = mintRow(id: mintId, state: 'SWEEP_SENT', kind: old.kind, cents: old.cents, tip: old.tip, refHeight: old.refHeight);
    _set(m);
    return m;
  }

  @override
  Future<List<VaultSummary>> vaults() async => vaultsAnswer;

  @override
  Future<RedeemPreview> redeemPreview({required String vaultTxid}) async {
    calls.add('redeemPreview $vaultTxid');
    if (redeemError != null) throw redeemError!;
    final v = vaultsAnswer.firstWhere((x) => x.vaultTxid == vaultTxid);
    final early = v.releasable ? 0 : v.earlyRedeemFeeZat;
    return RedeemPreview(
      previewId: 'rp-$vaultTxid',
      vaultTxid: vaultTxid,
      kind: v.releasable ? 'release' : 'redeem',
      burnCents: v.releasable ? 0 : v.cents,
      extraBurnCents: 0,
      changeCents: v.releasable ? 0 : balancesAnswer.yedCents - v.cents,
      yedInputs: v.releasable ? 0 : 1,
      feeZat: v.releasable ? 0 : 50000000 + early,
      protocolFeeZat: v.releasable ? 0 : 50000000,
      protocolFeeCents: v.releasable ? 0 : 100,
      pMintMicroUsd: v.releasable ? 0 : 520000,
      earlyRedeemFeeZat: early,
      earlyRedeemFeeUsdCents: early > 0 ? v.earlyRedeemFeeUsdCents : 0,
      lockHeight: v.lockHeight,
      payee: v.releasable ? '' : payee,
      networkFeeZat: 1000,
      networkFeeUsdCents: 0,
      collateralZat: v.collateralZat - (v.releasable ? 1000 : 50001000 + early),
      collateralAddress: fakeS,
      lockTime: v.lockHeight,
      expiryHeight: tip + 40,
      txid: 'ed' * 32,
    );
  }

  @override
  Future<RedeemResult> redeemConfirm({required String previewId}) async {
    calls.add('redeemConfirm $previewId');
    if (redeemConfirmError != null) throw redeemConfirmError!;
    final vaultTxid = previewId.substring(3);
    final v = vaultsAnswer.firstWhere((x) => x.vaultTxid == vaultTxid);
    return RedeemResult(
      txid: 'ed' * 32,
      verdict: 'ok',
      kind: v.releasable ? 'release' : 'redeem',
      burnCents: v.releasable ? 0 : v.cents,
      extraBurnCents: 0,
      changeCents: v.releasable ? 0 : balancesAnswer.yedCents - v.cents,
      feeZat: v.releasable ? 0 : 50000000 + v.earlyRedeemFeeZat,
      earlyRedeemFeeZat: v.releasable ? 0 : v.earlyRedeemFeeZat,
      payee: v.releasable ? '' : payee,
      collateralZat: v.collateralZat - (v.releasable ? 1000 : 50001000 + v.earlyRedeemFeeZat),
      collateralAddress: fakeS,
      lockTime: v.lockHeight,
      expiryHeight: tip + 40,
    );
  }

  @override
  Future<List<ClaimableItem>> claimable() async {
    calls.add('claimable');
    if (claimableError != null) throw claimableError!;
    return claimableAnswer;
  }

  @override
  Future<MintStatus> claim({required String vaultTxid, required ClaimTerms confirmed}) async {
    calls.add('claim $vaultTxid');
    calls.add('claim confirmed ${confirmed.maxBurnCents} ${confirmed.minOutZat}');
    if (claimError != null) throw claimError!;
    final c = claimableAnswer.firstWhere((x) => x.vaultTxid == vaultTxid);
    final m = mintRow(id: mintsAnswer.length + 1, state: 'CARRIER_SENT', kind: 'claim', cents: c.cents, tip: tip, refHeight: tip - 4, vaultTxid: vaultTxid);
    _set(m);
    return m;
  }

  @override
  Future<List<ClaimIntent>> claimIntents() async => intentsAnswer;

  @override
  Future<ReleasePreview> releasePreview({required String intent}) async {
    calls.add('releasePreview $intent');
    if (releaseError != null) throw releaseError!;
    // An own post-quantum coin (Balances.pqCoins): the core moves it like a released residual.
    if (balancesAnswer.pqCoins.contains(intent)) {
      return ReleasePreview(previewId: 'rl-$intent', kind: 'pq_move', intent: intent, valueZat: balancesAnswer.yecPqZat - 3000, recipientAddress: fakeS, feeZat: 3000, txid: 're' * 32);
    }
    final i = intentsAnswer.firstWhere((x) => x.intent == intent);
    return ReleasePreview(previewId: 'rl-$intent', kind: i.pqMove ? 'pq_move' : 'release', intent: intent, valueZat: i.pqMove ? i.valueZat - 1000 : i.valueZat, recipientAddress: i.pqMove || i.role != 'residual' ? fakeS : fakeOwnerPq, feeZat: 1000, txid: 're' * 32);
  }

  @override
  Future<ReleaseResult> releaseConfirm({required String previewId, String? acceptUnusualFee}) async {
    calls.add('releaseConfirm $previewId');
    final intent = previewId.substring(3);
    if (balancesAnswer.pqCoins.contains(intent)) {
      return ReleaseResult(txid: 're' * 32, verdict: 'ok', valueZat: balancesAnswer.yecPqZat - 3000);
    }
    final i = intentsAnswer.firstWhere((x) => x.intent == intent);
    intentsAnswer = [
      for (final x in intentsAnswer)
        if (x.intent == intent)
          ClaimIntent(intent: x.intent, vaultTxid: x.vaultTxid, role: x.role, valueZat: x.valueZat, state: 'RELEASING', height: x.height, releaseHeight: x.releaseHeight, blocksUntilRelease: 0, releasable: false, pqMove: false, cancelled: false, refundCents: x.refundCents, refundAddress: x.refundAddress, refundOwn: x.refundOwn, releaseTimeSecs: x.releaseTimeSecs, held: false, heldReason: '', spendTxid: 're' * 32, note: '')
        else
          x,
    ];
    return ReleaseResult(txid: 're' * 32, verdict: 'ok', valueZat: i.valueZat);
  }

  @override
  List<DefaultEndpoint> defaultServers({required NetworkId network}) => switch (network) {
    NetworkId.regtest => const [DefaultEndpoint(address: '127.0.0.1:9067', plain: true)],
    _ => const [],
  };

  @override
  Future<ServerProbe> probeServer({required String server, required bool plain, String? caPem, required NetworkId network}) async {
    calls.add('probe $server $plain ${network.name}${caPem == null ? '' : ' pinned'}');
    return ServerProbe(
      serverVersion: 'v0-dev',
      chainName: 'regtest',
      tip: 484,
      taddrSupport: true,
      yellowback: YellowbackStatus(present: yellowbackPresent, usable: yellowbackPresent, rpcversion: 6, enabled: true, active: true, serverVersion: 'lwd', feeZat: 1000),
    );
  }

  @override
  Future<Created> createWallet({String? seedWords, required String passphrase, int? birthday, required NetworkId network, required String server, required bool plain, String? caPem, required String dataDir}) async {
    if (createError != null) throw createError!;
    calls.add('create words=${seedWords != null} birthday=$birthday ${network.name} $server plain=$plain${caPem == null ? '' : ' pinned'}');
    if (seedWords != null) checkSeedWords(seedWords: seedWords);
    unlockedFlag = true;
    return Created(walletId: 'yew-test', seedWords: seedWords == null ? fakeWords : null, addressYe: fakeYe);
  }

  @override
  Future<String> unlock({required String seedWords, required String passphrase, required NetworkId network, required String server, required bool plain, String? caPem, required String dataDir}) async {
    if (unlockGate != null) await unlockGate!.future;
    calls.add('unlock${caPem == null ? '' : ' pinned'}');
    unlockedFlag = true;
    return 'yew-test';
  }

  /// Makes the next createWallet throw (the network switch's failure path).
  Object? createError;

  /// Holds unlock until completed (progress shown meanwhile).
  Completer<void>? unlockGate;

  /// Holds lock until completed (a screen pushed meanwhile).
  Completer<void>? lockGate;

  @override
  Future<void> lock() async {
    if (lockGate != null) await lockGate!.future;
    calls.add('lock');
    unlockedFlag = false;
  }

  @override
  bool isUnlocked() => unlockedFlag;

  @override
  Future<void> setServer({required String server, required bool plain, String? caPem}) async => calls.add('setServer $server $plain${caPem == null ? '' : ' pinned'}');

  @override
  Future<Status> status() async => Status(
    walletId: 'yew-test',
    network: NetworkId.regtest,
    server: '127.0.0.1:9267',
    plain: true,
    caPinned: false,
    serverVersion: 'v0-dev',
    chainName: 'regtest',
    branchId: '19bd2d2f',
    tip: 484,
    birthday: 1,
    syncHeight: 484,
    addresses: 40,
    yellowback: YellowbackStatus(present: yellowbackPresent, usable: yellowbackPresent, rpcversion: 6, enabled: true, active: true, serverVersion: 'lwd', feeZat: 1000),
    coreVersion: '0.1.0',
  );

  @override
  Future<Balances> balances() async => balancesAnswer;

  @override
  Future<AddressPair> receiveAddress({ReceiveKind kind = ReceiveKind.transparent, required bool fresh}) async {
    if (kind == ReceiveKind.shielded) return privateAddress;
    if (kind == ReceiveKind.pqFalcon) return pqFalconAddress;
    if (kind == ReceiveKind.pqSlh) return pqSlhAddress;
    if (kind == ReceiveKind.pqBonsai) {
      if (features.bonsai.state != FeatureState.active) {
        throw const YewError(kind: ErrorKind.refused, message: 'Bonsai addresses cannot be used on this network yet.');
      }
      return const AddressPair(ye: '', s: fakeS, path: "m/44'/347'/0'/0/0 (Bonsai)", coveredBySeed: true, address: fakeBonsai, kind: ReceiveKind.pqBonsai);
    }
    if (kind == ReceiveKind.multisig) {
      final saved = msAccounts.where((a) => a.saved).toList();
      if (saved.isEmpty) throw const YewError(kind: ErrorKind.refused, message: multisigSaveFirst);
      return AddressPair(ye: '', s: '', path: 'shared address', coveredBySeed: false, address: saved.last.address, kind: ReceiveKind.multisig);
    }
    if (fresh) this.fresh++;
    return address;
  }

  @override
  Future<AddressPair> newShieldedAddress() async {
    freshPrivate++;
    calls.add('newShieldedAddress');
    privateAddress = const AddressPair(ye: '', s: '', path: "m/32'/347'/0'", coveredBySeed: true, address: fakeZ2, kind: ReceiveKind.shielded);
    return privateAddress;
  }

  @override
  Future<ParamsStatus> paramsStatus() async => ParamsStatus(ready: !paramsNeeded, verified: false, missingBytes: paramsNeeded ? 51551256 : 0, totalBytes: 51551256);

  @override
  Stream<ParamsProgress> downloadParams({required String baseUrl}) {
    calls.add('downloadParams $baseUrl');
    if (paramsController != null) return paramsController!.stream;
    if (paramsError != null) return Stream.error(paramsError!);
    paramsNeeded = false;
    return Stream.fromIterable(paramsEvents);
  }

  @override
  Future<List<AddressPair>> addresses() async => [address, const AddressPair(ye: 'yr1second', s: 'smSecond', path: 'imported', coveredBySeed: false, address: 'smSecond', kind: ReceiveKind.transparent)];

  @override
  Future<HistoryPage> history({required int page, required int pageSize}) async => HistoryPage(rows: historyAnswer, page: page, total: historyAnswer.length);

  @override
  Future<YecPreview> sendYecPreview({required String to, required int zat, required bool sendEverything, bool allowLinking = false, String? memo}) async {
    calls.add('yecPreview $to $zat $sendEverything${memo == null ? '' : ' memo=$memo'}${allowLinking ? ' link' : ''}');
    if (linkingText != null && !allowLinking) throw YewError(kind: ErrorKind.addressLinkingNeeded, message: linkingText!);
    if (yecPreviewError != null) throw yecPreviewError!;
    final private = yecFunding == YecFunding.shielded;
    return YecPreview(previewId: 'p1', to: to, amountZat: zat, amountBumped: zat == 10000, feeZat: 1000, changeZat: 150000000 - zat - 1000, inputs: 1, usesReserve: sendEverything, keepsReservedZat: 105000, expiryHeight: 524, txid: private ? '' : 'aa' * 32, funding: yecFunding, revealsShielded: revealsShielded, memo: memo, paramsNeeded: private && paramsNeeded);
  }

  @override
  Future<SendResult> sendYecConfirm({required String previewId}) async {
    calls.add('yecConfirm $previewId');
    if (yecConfirmError != null) {
      final e = yecConfirmError!;
      yecConfirmError = null;
      throw e;
    }
    return SendResult(txid: 'aa' * 32, verdict: 'ok');
  }

  // ---- S4: moves between the own private and public balances.
  Object? movePreviewError;

  @override
  Future<YecPreview> movePreview({required MoveDirection direction, int? amountZat, bool allowLinking = false}) async {
    calls.add('movePreview ${direction.name} ${amountZat ?? 'all'}${allowLinking ? ' link' : ''}');
    if (linkingText != null && !allowLinking) throw YewError(kind: ErrorKind.addressLinkingNeeded, message: linkingText!);
    if (movePreviewError != null) throw movePreviewError!;
    final toPrivate = direction == MoveDirection.toPrivate;
    const fee = 1000; // the node's fee (yew-core any_to_any::node_fee)
    final zat = amountZat ?? (toPrivate ? balancesAnswer.yecZat : balancesAnswer.yecShieldedSpendableZat) - fee;
    return YecPreview(previewId: 'm1', to: toPrivate ? fakeZ : fakeS, amountZat: zat, amountBumped: false, feeZat: fee, changeZat: 0, inputs: 1, usesReserve: false, keepsReservedZat: balancesAnswer.yecReservedZat, expiryHeight: 525, txid: '', funding: toPrivate ? YecFunding.transparent : YecFunding.shielded, revealsShielded: !toPrivate, memo: null, paramsNeeded: paramsNeeded);
  }

  @override
  Future<SendResult> moveConfirm({required String previewId}) async {
    calls.add('moveConfirm $previewId');
    return SendResult(txid: 'mm' * 32, verdict: 'ok');
  }

  // ---- beta2 D-8: sends from an own post-quantum address.
  /// The server offers Yellowback (the capability post-quantum coins are listed under).
  bool yellowbackPresent = true;

  /// The fake sync's `Done` reports a server that cannot index post-quantum addresses.
  bool pqUnindexed = false;
  String historyNote = '';
  String behindNote = '';
  List<PqSource> pqSourcesAnswer = const [];
  Object? pqPreviewError;
  Object? pqConfirmError;
  /// The core's unusual-fee note on the next PQ preview (review YEW-REVIEW-3 M1).
  String? pqFeeNote;
  String? pqFeeAck;
  /// The browser: no signing time measured (review YEW-REVIEW-3 L5).
  bool pqSignUnmeasured = false;
  AddressPair pqFalconAddress = const AddressPair(ye: '', s: fakeS, path: "m/44'/347'/0'/0/0 (FN-DSA-512)", coveredBySeed: true, address: fakePqFalcon, kind: ReceiveKind.pqFalcon);
  AddressPair pqSlhAddress = const AddressPair(ye: '', s: fakeS, path: "m/44'/347'/0'/0/0 (SLH-DSA-SHA2-128s)", coveredBySeed: true, address: fakePqSlh, kind: ReceiveKind.pqSlh);

  @override
  Future<List<PqSource>> pqSources() async => pqSourcesAnswer;

  /// Sources whose build the fake refuses in [pqSendPreviewAuto] (as a fee above the margin does).
  Set<String> pqAutoRefused = {};

  /// The core's D3a order over [pqSourcesAnswer]: Falcon, SLH-DSA, Bonsai, largest first, each
  /// holding more than [zat]; the first that builds is previewed ([pqSendPreview]).
  @override
  Future<PqSendPreviewInfo?> pqSendPreviewAuto({required String to, required int zat}) async {
    calls.add('pqPreviewAuto $to $zat');
    int rank(int scheme) => switch (scheme) { 2 => 0, 1 => 1, _ => 2 };
    final candidates = pqSourcesAnswer.where((s) => s.balanceZat > zat).toList()
      ..sort((a, b) => rank(a.scheme) != rank(b.scheme) ? rank(a.scheme).compareTo(rank(b.scheme)) : b.balanceZat.compareTo(a.balanceZat));
    Object? first;
    for (final c in candidates) {
      if (pqAutoRefused.contains(c.address)) {
        first ??= YewError(kind: ErrorKind.refused, message: 'Insufficient transparent funds, have ${c.balanceZat}, need more');
        continue;
      }
      return pqSendPreview(from: c.address, to: to, zat: zat);
    }
    if (first != null) throw first;
    return null;
  }

  @override
  Future<PqSendPreviewInfo> pqSendPreview({required String from, required String to, required int zat}) async {
    calls.add('pqPreview $from $to $zat');
    if (pqPreviewError != null) throw pqPreviewError!;
    final slh = from.startsWith('rqs');
    return PqSendPreviewInfo(
      previewId: 'q1',
      from: from,
      schemeName: slh ? 'SLH-DSA-SHA2-128s' : from.startsWith('rqb') ? 'Bonsai' : 'FN-DSA-512',
      to: to,
      amountZat: zat,
      amountBumped: false,
      feeZat: slh ? 2000 : from.startsWith('rqb') ? 26500 : 1000,
      changeZat: 50000,
      inputs: 1,
      sizeBytes: slh ? 8120 : 1800,
      signMillis: pqSignUnmeasured ? null : BigInt.from(slh ? 900 : 12),
      feeNote: pqFeeNote,
      unusualFeeAck: pqFeeAck,
      expiryHeight: 524,
      txid: 'qq' * 32,
      fromPrivate: false,
    );
  }

  List<MiningReward> miningRewardsAnswer = const [];

  @override
  Future<List<MiningReward>> miningRewards() async => miningRewardsAnswer;

  @override
  Future<PqSendPreviewInfo> rewardMovePreview({required String from}) async {
    calls.add('rewardMovePreview $from');
    final total = miningRewardsAnswer.where((r) => r.address == from && r.maturesIn == 0).fold<int>(0, (a, r) => a + r.valueZat);
    return PqSendPreviewInfo(
      previewId: 'r1',
      from: from,
      schemeName: 'FN-DSA-512',
      to: fakeZ,
      amountZat: total - 65000,
      amountBumped: false,
      feeZat: 65000,
      changeZat: 0,
      inputs: 1,
      sizeBytes: 2600,
      signMillis: BigInt.from(12),
      feeNote: null,
      unusualFeeAck: null,
      expiryHeight: 524,
      txid: 'rr' * 32,
      fromPrivate: false,
    );
  }

  @override
  Future<YecPreview> rewardShieldPreview({required String from}) async {
    calls.add('rewardShieldPreview $from');
    final total = miningRewardsAnswer.where((r) => r.address == from && r.maturesIn == 0).fold<int>(0, (a, r) => a + r.valueZat);
    return YecPreview(previewId: 'rs1', to: fakeZ, amountZat: total - 1000, amountBumped: false, feeZat: 1000, changeZat: 0, inputs: 1, usesReserve: false, keepsReservedZat: 0, expiryHeight: 525, txid: '', funding: YecFunding.transparent, revealsShielded: false, memo: null, paramsNeeded: false);
  }

  @override
  Future<PqSendPreviewInfo> privatePqSendPreview({required String to, required int zat, bool allowNoteLookup = false}) async {
    calls.add(allowNoteLookup ? 'privatePqPreview $to $zat lookup' : 'privatePqPreview $to $zat');
    if (noteLookupText != null && !allowNoteLookup) throw YewError(kind: ErrorKind.noteLookupNeeded, message: noteLookupText!);
    if (pqPreviewError != null) throw pqPreviewError!;
    return PqSendPreviewInfo(
      previewId: 'zq1',
      from: '',
      schemeName: to.startsWith('rqs') ? 'SLH-DSA-SHA2-128s' : 'FN-DSA-512',
      to: to,
      amountZat: zat,
      amountBumped: false,
      feeZat: 2000,
      changeZat: 40000,
      inputs: 1,
      sizeBytes: 2801,
      signMillis: BigInt.from(4100),
      feeNote: pqFeeNote,
      unusualFeeAck: pqFeeAck,
      expiryHeight: 524,
      txid: 'zz' * 32,
      fromPrivate: true,
    );
  }

  /// Set: the server refuses the shared signature of a post-quantum send. The first
  /// [pqSendConfirm] then sends nothing and answers ErrorKind.sendRebuilt; this is the rebuilt
  /// send the core keeps under the same id ([pqSendRebuilt]).
  PqSendRebuiltInfo? pqRebuilt;

  /// The preview ids under which a rebuilt send is kept.
  final Set<String> pqRebuiltHeld = {};

  @override
  Future<SendResult> pqSendConfirm({required String previewId, String? acceptUnusualFee}) async {
    calls.add('pqConfirm $previewId${acceptUnusualFee == null ? '' : ' ack=$acceptUnusualFee'}');
    // the core's rule: this call never sends a rebuilt send
    if (pqRebuiltHeld.contains(previewId)) throw YewError(kind: ErrorKind.sendRebuilt, message: pqRebuilt!.notice);
    // the core's rule: a flagged fee needs exactly its acknowledgement
    if (pqFeeAck != null && acceptUnusualFee != pqFeeAck) {
      throw const YewError(kind: ErrorKind.other, message: 'unusual-fee: this fee needs its own confirmation.');
    }
    if (pqConfirmError != null) throw pqConfirmError!;
    if (pqRebuilt != null) {
      pqRebuiltHeld.add(previewId);
      throw YewError(kind: ErrorKind.sendRebuilt, message: pqRebuilt!.notice);
    }
    return SendResult(txid: 'qq' * 32, verdict: 'ok');
  }

  @override
  Future<PqSendRebuiltInfo> pqSendRebuilt({required String previewId}) async {
    calls.add('pqRebuilt $previewId');
    if (!pqRebuiltHeld.contains(previewId)) {
      throw const YewError(kind: ErrorKind.previewExpired, message: 'This preview is no longer valid. Start the send again.');
    }
    return pqRebuilt!;
  }

  @override
  Future<SendResult> pqSendConfirmRebuilt({required String previewId, required int feeZat, String? acceptUnusualFee}) async {
    calls.add('pqConfirmRebuilt $previewId fee=$feeZat${acceptUnusualFee == null ? '' : ' ack=$acceptUnusualFee'}');
    if (!pqRebuiltHeld.contains(previewId)) {
      throw const YewError(kind: ErrorKind.previewExpired, message: 'This preview is no longer valid. Start the send again.');
    }
    final q = pqRebuilt!.preview;
    // the core's rules: the fee named is the rebuilt send's own, and so is the acknowledgement
    if (feeZat != q.feeZat) throw YewError(kind: ErrorKind.sendRebuilt, message: pqRebuilt!.notice);
    if (acceptUnusualFee != q.unusualFeeAck) {
      throw const YewError(kind: ErrorKind.other, message: 'unusual-fee: this fee needs its own confirmation.');
    }
    pqRebuiltHeld.remove(previewId);
    return SendResult(txid: 'rr' * 32, verdict: 'ok');
  }

  /// A rebuilt send as the core returns it: [previewId]'s send at [feeZat] (was [firstFeeZat]).
  static PqSendRebuiltInfo rebuiltInfo({
    required String previewId,
    required String from,
    required String to,
    required int amountZat,
    required int firstAmountZat,
    required int feeZat,
    required int firstFeeZat,
    required int changeZat,
    required int firstChangeZat,
    int inputs = 2,
    String? feeNote,
    String? unusualFeeAck,
  }) {
    const refusal = 'send rejected (-26): 64: pq-shared-signature-not-yet';
    return PqSendRebuiltInfo(
      preview: PqSendPreviewInfo(
        previewId: previewId,
        from: from,
        schemeName: 'FN-DSA-512',
        to: to,
        amountZat: amountZat,
        amountBumped: false,
        feeZat: feeZat,
        changeZat: changeZat,
        inputs: inputs,
        sizeBytes: 3300,
        signMillis: BigInt.from(24),
        feeNote: feeNote,
        unusualFeeAck: unusualFeeAck,
        expiryHeight: 560,
        txid: 'rr' * 32,
        fromPrivate: false,
      ),
      notice:
          'The server refused the send: $refusal. It does not accept one signature for several coins of an address yet. '
          'The send was signed again, each coin by itself, and is not sent yet. Confirm the new fee to send it.',
      refusal: refusal,
      firstFeeZat: firstFeeZat,
      firstAmountZat: firstAmountZat,
      firstChangeZat: firstChangeZat,
      firstInputs: inputs,
    );
  }

  @override
  Future<YedPreview> sendYedPreview({required List<Recipient> recipients}) async {
    calls.add('yedPreview ${recipients.map((r) => '${r.address}:${r.cents}').join(',')}');
    if (yedPreviewError != null) throw yedPreviewError!;
    final total = recipients.fold<int>(0, (a, r) => a + r.cents);
    return YedPreview(previewId: 'p2', recipients: recipients, totalCents: total, stage: 'single', yedInputs: 1, changeCents: 5000 - total, yecInputs: 1, feeZat: 1000, feeUsdCents: 1, yecChangeZat: 84000, expiryHeight: 524, txid: 'bb' * 32, dryRun: dryRun);
  }

  @override
  Future<SendResult> sendYedConfirm({required String previewId, String? acceptUnusualFee}) async {
    calls.add('yedConfirm $previewId');
    if (yedConfirmError != null) throw yedConfirmError!;
    return SendResult(txid: 'bb' * 32, verdict: 'ok');
  }

  @override
  Future<WifExport> exportWif({required String address}) async {
    calls.add('exportWif $address');
    return WifExport(addressYe: fakeYe, addressS: fakeS, wif: 'cVfakeWif1111111111111111111111111111111111111111111', coveredBySeed: true);
  }

  @override
  Future<AddressPair> importWif({required String wif, int? birthday}) async {
    calls.add('importWif $birthday');
    return const AddressPair(ye: 'yr1imported', s: 'smImported', path: 'imported', coveredBySeed: false, address: 'smImported', kind: ReceiveKind.transparent);
  }

  @override
  Stream<SyncEvent> syncNow() {
    calls.add('sync');
    if (syncController != null) return syncController!.stream;
    return Stream.fromIterable([
      const SyncEvent(stage: SyncStage.connecting, message: 'Connecting', tip: 0, syncHeight: 0, yellowbackUsable: false, percent: 0, shieldedHeight: 0, shieldedSendable: false, shieldedMessage: '', pqUnindexed: false, historyNote: '', behindNote: ''),
      SyncEvent(stage: SyncStage.probing, message: 'Yellowback service present', tip: 484, syncHeight: 0, yellowbackUsable: yellowbackPresent, percent: 0, shieldedHeight: 0, shieldedSendable: false, shieldedMessage: '', pqUnindexed: false, historyNote: '', behindNote: ''),
      SyncEvent(stage: SyncStage.done, message: 'Synced to 484', tip: 484, syncHeight: 484, yellowbackUsable: yellowbackPresent, percent: 100, shieldedHeight: 0, shieldedSendable: false, shieldedMessage: '', pqUnindexed: pqUnindexed, historyNote: historyNote, behindNote: behindNote),
    ]);
  }

  @override
  String generateSeedWords({required int words}) => fakeWords;

  @override
  void checkSeedWords({required String seedWords}) {
    if (seedWords.trim() != fakeWords) {
      throw const YewError(kind: ErrorKind.input, message: 'bad mnemonic: invalid checksum');
    }
  }

  @override
  AddressCheck validateAddress({required NetworkId network, required String address}) => address.startsWith('yregtestsapling1')
      ? const AddressCheck(valid: true, kind: 'sapling', yellowbackForm: false, message: '')
      // The 53-character post-quantum regtest forms (the core's kinds; vectors: a q/attest node's
      // vault_getnewowner pairs, D-9 forms): rq… plain YEC, yrf… a Falcon YED holder, yrs… an SLH-DSA owner.
      : address.length == 53 && address.startsWith('rq')
      ? const AddressCheck(valid: true, kind: 'pq_yec', yellowbackForm: false, message: '')
      : address.length == 53 && address.startsWith('yrf')
      ? const AddressCheck(valid: true, kind: 'pq', yellowbackForm: true, message: '')
      : address.length == 53 && address.startsWith('yrs')
      ? AddressCheck(valid: false, kind: 'pq_owner', yellowbackForm: true, message: '$address is a post-quantum vault-owner address, not a payment address')
      : address.startsWith('yr1') || address.startsWith('sm')
      ? AddressCheck(valid: true, kind: 'p2pkh', yellowbackForm: address.startsWith('yr1'), message: '')
      : const AddressCheck(valid: false, kind: '', yellowbackForm: false, message: 'not a Regtest address: bad base58check');

  @override
  String coreVersion() => '0.1.0-test';

  // ---- beta7 (CL-14): feature states, Bonsai, Falcon multisig, scripted.
  PqFeatures features = featuresOff;
  List<BonsaiKeyInfo> bonsaiKeysAnswer = const [];
  List<MultisigAccountInfo> msAccounts = [];
  /// An error to throw from the multisig call of that name (`describe`, `sign`, `combine`, `send`, `join`, `create`).
  final Map<String, Object> msErrors = {};
  int msSignatures = 0;

  void _msFail(String name) {
    calls.add('multisig.$name');
    final e = msErrors[name];
    if (e != null) throw e;
  }

  MultisigAccountInfo _account({required bool saved, String label = ''}) => MultisigAccountInfo(
    id: 'ab' * 32,
    address: saved ? fakeMultisig : '',
    saved: saved,
    k: 2,
    n: 3,
    label: label,
    keyAddresses: const [fakeCosigner, fakeCosigner2, fakePqFalcon],
    ownKey: 0,
    ownPlace: 0,
    checkCode: fakeCheckCode,
    balanceZat: 300000000,
    lockedZat: 0,
    coins: 2,
  );

  /// A 2-of-3 payment of 1 YEC with [signed] signatures.
  MultisigDraftInfo draft({int signed = 0, bool checked = true}) => MultisigDraftInfo(
    id: 'cd' * 32,
    text: 'YPMT-payment-file-$signed',
    from: fakeMultisig,
    inputs: const [MultisigInput(outpoint: 'aa00:0', amountZat: 300000000)],
    outputs: const [
      MultisigOutput(address: fakeS, amountZat: 100000000, change: false),
      MultisigOutput(address: fakeMultisig, amountZat: 199990000, change: true),
    ],
    feeZat: 10000,
    expiryHeight: 1636,
    signed: signed,
    needed: 2,
    signers: [if (signed > 0) fakeCosigner, if (signed > 1) fakeCosigner2],
    invalidSigners: const [],
    checked: checked,
    complete: signed >= 2,
    lines: const [],
    notes: const [],
    unusualFeeAck: null,
    feeNote: null,
  );

  /// Scripted network features; null = a regtest node with PQREADY and Vault active from block 1,
  /// Bonsai, multisig and shared signatures as [features], YED armed where the service is present.
  NetworkFeatures? networkFeaturesAnswer;

  @override
  Future<NetworkFeatures> networkFeatures() async =>
      networkFeaturesAnswer ??
      networkFeaturesOf(
        pq: feature('pqaddresses', FeatureState.active, 1),
        bonsai: features.bonsai,
        multisig: features.multisig,
        sharedSignatures: features.sharedSignatures,
        vault: feature('vault', FeatureState.active, 1),
        yedArmed: yellowbackPresent,
      );

  @override
  Future<PqFeatures> pqFeatures() async => features;

  @override
  Future<List<BonsaiKeyInfo>> bonsaiKeys() async => bonsaiKeysAnswer;

  @override
  Future<CosignerKeyInfo> multisigNewKey() async {
    calls.add('multisig.newKey');
    return const CosignerKeyInfo(index: 0, address: fakeCosigner);
  }

  @override
  Future<CosignerKeyInfo> multisigMyKey() async {
    calls.add('multisig.myKey');
    return const CosignerKeyInfo(index: 0, address: fakeCosigner);
  }

  @override
  Future<MultisigAccountInfo> multisigCreate({required int k, required List<String> keys, required String label}) async {
    _msFail('create');
    calls.add('multisig.create $k ${keys.length}');
    final a = _account(saved: false, label: label);
    msAccounts = [a];
    return a;
  }

  @override
  Future<MultisigAccountInfo> multisigJoin({required String record, required String label, required bool watchOnly}) async {
    _msFail('join');
    calls.add('multisig.join ${watchOnly ? 'view' : 'holder'}');
    final a = _account(saved: false, label: label);
    msAccounts = [a];
    return a;
  }

  @override
  Future<List<MultisigAccountInfo>> multisigAccounts() async => msAccounts;

  @override
  Future<String> multisigExport({required String id}) async {
    calls.add('multisig.export');
    return 'multisig account file $id';
  }

  @override
  Future<MultisigAccountInfo> multisigFileSaved({required String id}) async {
    calls.add('multisig.saved');
    final a = _account(saved: true, label: msAccounts.isEmpty ? '' : msAccounts.first.label);
    msAccounts = [a];
    return a;
  }

  @override
  Future<MultisigDraftInfo> multisigDraftNew({required String id, required String to, required int zat, required bool subtractFee, int? expiryDelta}) async {
    _msFail('new');
    calls.add('multisig.new $to $zat ${expiryDelta ?? 1152}');
    return draft(checked: false);
  }

  @override
  Future<MultisigDraftInfo> multisigDescribe({required String text}) async {
    _msFail('describe');
    return draft(signed: msSignatures);
  }

  @override
  Future<MultisigDraftInfo> multisigSign({required String text, String? acceptUnusualFee}) async {
    _msFail('sign');
    msSignatures++;
    return draft(signed: msSignatures);
  }

  @override
  Future<MultisigDraftInfo> multisigCombine({required List<String> texts}) async {
    _msFail('combine');
    msSignatures = texts.length;
    return draft(signed: msSignatures, checked: false);
  }

  @override
  Future<SendResult> multisigSend({required String text, String? acceptUnusualFee}) async {
    _msFail('send');
    return SendResult(txid: 'ms' * 32, verdict: '');
  }

  @override
  String pqUnindexedNote() => 'post-quantum addresses not looked up';
}

/// The app over the fake, with an in-memory keystore and no biometric prompt.
class Harness {
  Harness({bool withWallet = false, NetworkId network = NetworkId.regtest}) {
    if (withWallet) {
      secrets.write('seed', fakeWords);
      secrets.write('settings', WalletSettings(server: '127.0.0.1:9267', plain: true, network: network, trustAccepted: true).encode());
    }
    state = AppState(api: api, secrets: secrets, auth: const NoAuthenticator(), dirs: const FixedDataDirs('/tmp/yew-test'))
      ..mintPollInterval = null;
  }

  final FakeWalletApi api = FakeWalletApi();
  final MemorySecretStore secrets = MemorySecretStore();
  late final AppState state;

  YewApp get app => YewApp(state: state);

  /// Pump the app on a phone-tall viewport (the screens are lazy ListViews).
  Future<void> pump(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1080, 2400);
    tester.view.devicePixelRatio = 2.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(app);
    await tester.pumpAndSettle();
  }
}
