// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The interface every screen depends on (plan §3.4). One implementation is the generated
// flutter_rust_bridge functions (rust_wallet_api.dart); the widget tests use a fake. The
// models are the generated data classes of src/rust/api.dart: plain, const, no behaviour.
import '../src/rust/api.dart';

export '../src/rust/api.dart'
    show
        AddressCheck,
        AddressPair,
        Balances,
        BonsaiKeyInfo,
        CosignerKeyInfo,
        FeatureInfo,
        FeatureState,
        MultisigAccountInfo,
        MultisigDraftInfo,
        MultisigInput,
        MultisigOutput,
        PqFeatures,
        ClaimableItem,
        ClaimIntent,
        ClaimTerms,
        Created,
        DefaultEndpoint,
        DryRun,
        ErrorKind,
        HistoryItem,
        HistoryPage,
        MintAvailability,
        MintEstimate,
        MintStatus,
        MintTerms,
        MiningReward,
        MoveDirection,
        NetworkFeatures,
        NetworkId,
        ParamsProgress,
        ParamsStatus,
        PqSendPreviewInfo,
        PqSendRebuiltInfo,
        PqSource,
        ReceiveKind,
        Recipient,
        RedeemPreview,
        RedeemResult,
        ReleasePreview,
        ReleaseResult,
        SendResult,
        ServerProbe,
        Status,
        SyncEvent,
        SyncStage,
        VaultSummary,
        WifExport,
        YecFunding,
        YecPreview,
        YedPreview,
        YellowbackStatus,
        YewError;

abstract class WalletApi {
  /// The default endpoints for a network, in order (none for mainnet until the Yellowback lead
  /// architect supplies them; the fast testnet's server for testnet: docs/release.md "Default endpoints").
  List<DefaultEndpoint> defaultServers({required NetworkId network});

  /// [caPem] pins one certificate (PEM) as the only trust anchor for the server (audit G-4);
  /// null or empty = the platform's roots plus the bundled Mozilla roots.
  Future<ServerProbe> probeServer({
    required String server,
    required bool plain,
    String? caPem,
    required NetworkId network,
  });

  Future<Created> createWallet({
    String? seedWords,
    required String passphrase,
    int? birthday,
    required NetworkId network,
    required String server,
    required bool plain,
    String? caPem,
    required String dataDir,
  });

  Future<String> unlock({
    required String seedWords,
    required String passphrase,
    required NetworkId network,
    required String server,
    required bool plain,
    String? caPem,
    required String dataDir,
  });

  Future<void> lock();

  bool isUnlocked();

  Future<void> setServer({required String server, required bool plain, String? caPem});

  Future<Status> status();

  Future<Balances> balances();

  /// The receive address of [kind]: `s…` (transparent), `yb…` (YED), `ys1…` (private), or the
  /// receive key's post-quantum pair (`sqf…` FN-DSA-512, `sqs…` SLH-DSA).
  Future<AddressPair> receiveAddress({ReceiveKind kind = ReceiveKind.transparent, required bool fresh});

  /// A new private address of the same private balance (Receive → "New private address").
  Future<AddressPair> newShieldedAddress();

  Future<List<AddressPair>> addresses();

  Future<HistoryPage> history({required int page, required int pageSize});

  /// Funded privacy first by the core; [memo] only for a private (`ys1…`) recipient. Public
  /// funding takes one public address's coins; with [allowLinking] (after the user agreed to
  /// ErrorKind.addressLinkingNeeded's text, beta2 D-5) the core may combine several addresses.
  Future<YecPreview> sendYecPreview({
    required String to,
    required int zat,
    required bool sendEverything,
    bool allowLinking = false,
    String? memo,
  });

  Future<SendResult> sendYecConfirm({required String previewId});

  /// Move YEC between the wallet's own private and public balances (yew-shielded plan S4);
  /// [amountZat] null = all, less the fee. The preview is a send preview to the own address.
  /// [allowLinking]: as [sendYecPreview], for a move to the private balance.
  Future<YecPreview> movePreview({required MoveDirection direction, int? amountZat, bool allowLinking = false});

  Future<SendResult> moveConfirm({required String previewId});

  /// The wallet's post-quantum addresses holding spendable YEC (beta2 D-8), Bonsai included,
  /// largest first. Empty on a server without Yellowback.
  Future<List<PqSource>> pqSources();

  /// A send from the own post-quantum address [from] to a public address (`s…`, `sqf…`, `sqs…`):
  /// planned and signed by the core (the planner yewd uses), nothing broadcast.
  Future<PqSendPreviewInfo> pqSendPreview({required String from, required String to, required int zat});

  /// Automatic from post-quantum YEC (UX plan D3a), once private and public fall short: the core
  /// picks the first own address, Falcon, then SLH-DSA, then Bonsai, that pays [zat] with its own
  /// fee. Null when no address holds more than [zat]. Confirm with [pqSendConfirm].
  Future<PqSendPreviewInfo?> pqSendPreviewAuto({required String to, required int zat});

  Future<SendResult> pqSendConfirm({required String previewId, String? acceptUnusualFee});

  /// The send kept under [previewId] after [pqSendConfirm] answered ErrorKind.sendRebuilt: the
  /// server refused the shared signature and the core signed the send again, each coin by itself.
  /// Nothing was sent. Show it (the new fee against the first, every amount that changed) before
  /// [pqSendConfirmRebuilt].
  Future<PqSendRebuiltInfo> pqSendRebuilt({required String previewId});

  /// The second confirmation of a rebuilt send, under the same [previewId]. [feeZat] is the fee
  /// the user confirmed: the core sends only when it is the rebuilt send's own. An unusual fee
  /// needs the rebuilt send's own acknowledgement.
  Future<SendResult> pqSendConfirmRebuilt({required String previewId, required int feeZat, String? acceptUnusualFee});

  /// The wallet's mining rewards (coinbase outputs; beta4), oldest first: in no balance and no
  /// send until moved to the private balance at the exact amount.
  Future<List<MiningReward>> miningRewards();

  /// "Move to Sapling" for the mature mining rewards of the own post-quantum address [from]:
  /// the exact amount (rewards less fee, no change), proven at the preview (the proving files
  /// first), confirmed with [pqSendConfirm].
  Future<PqSendPreviewInfo> rewardMovePreview({required String from});

  /// The same for an own public (`s…`) address: a shield of the exact amount, confirmed with
  /// [moveConfirm].
  Future<YecPreview> rewardShieldPreview({required String from});

  /// A send from the private balance to a post-quantum address (`sqf…`/`sqs…`; beta2 D-2):
  /// proven at the preview (the proving files first), confirmed with [pqSendConfirm]. The
  /// preview's `fromPrivate` is set: the amount and the recipient become visible on the chain.
  /// The notes' transactions come from the wallet's store; with [allowNoteLookup] the core may ask
  /// the server for those it lacks (after the user agreed to ErrorKind.noteLookupNeeded's text).
  Future<PqSendPreviewInfo> privatePqSendPreview({required String to, required int zat, bool allowNoteLookup = false});

  /// The Sapling proving files on this device (no network).
  Future<ParamsStatus> paramsStatus();

  /// Fetch the proving files from [baseUrl] (Settings; no host is compiled in), each kept only
  /// if its SHA-256 matches the core's pin. Ends with a `finished` event.
  Stream<ParamsProgress> downloadParams({required String baseUrl});

  Future<YedPreview> sendYedPreview({required List<Recipient> recipients});

  Future<SendResult> sendYedConfirm({required String previewId, String? acceptUnusualFee});

  Future<WifExport> exportWif({required String address});

  Future<AddressPair> importWif({required String wif, int? birthday});

  Stream<SyncEvent> syncNow();

  // ---- Yellowback operations (plan §3.4, §5.3; Phase W4). Every broadcast runs through the
  // core's gate; the app only renders the rows the core returns.

  /// Whether a mint can be made now (hardening H-1, H-5): `allowed`, else the `reason` the Mint
  /// screen shows instead of the form (the price not armed under `mintRequiresArmed`, or no
  /// term class mintable). Connects; no sync.
  Future<MintAvailability> mintAvailability();

  /// [from]: where the YEC comes from (beta2 D-3): empty = the public balance, else one of the
  /// wallet's post-quantum addresses holding YEC ([pqSources]).
  Future<MintEstimate> mintEstimate({required int cents, required int lockBlocks, String from = ''});

  /// [confirmed] is the estimate the user saw: the core refuses a server answer whose
  /// collateral, fee, payee or class differs from it (audit G-2).
  Future<MintStatus> mintStart({required int cents, required int lockBlocks, required MintTerms confirmed});

  Future<MintStatus> mintStatus({required int mintId});

  Future<List<MintStatus>> mints();

  /// The MINT or CLAIM over a confirmed carrier. A main fee above what the start accepted is
  /// refused (`unusual-fee: …`, with a new acknowledgement in the message); [acceptUnusualFee]
  /// passes that acknowledgement back (review YEW-REVIEW-5 M2).
  Future<MintStatus> mintFinish({required int mintId, String? acceptUnusualFee});

  Future<MintStatus> mintSweep({required int mintId});

  /// Forget the YEC price reports the unusual-fee check compares against (review YEW-REVIEW-5
  /// M1): until three days have reported again, every fee above 0.1 YEC needs its own confirmation.
  Future<void> resetFeeReference();

  Future<List<VaultSummary>> vaults();

  /// Build and sign the redeem (or VOID release); nothing is sent. The preview carries the
  /// fee, its payee and the collateral returned, shown before the slider (audit G-2).
  Future<RedeemPreview> redeemPreview({required String vaultTxid});

  Future<RedeemResult> redeemConfirm({required String previewId});

  Future<List<ClaimableItem>> claimable();

  /// [confirmed] is the debt and the take the user saw on the row (H-9.3): the core refuses
  /// before signing when the server's numbers would burn more YED or pay less YEC.
  Future<MintStatus> claim({required String vaultTxid, required ClaimTerms confirmed});

  /// The claim intents paying this wallet (the vault upgrade): a claim's collateral waits in an
  /// intent for the claim delay, then is released; an attestor may cancel it before. No network.
  Future<List<ClaimIntent>> claimIntents();

  /// Build and sign the release of a matured intent (`txid:n`); nothing is sent.
  Future<ReleasePreview> releasePreview({required String intent});

  Future<ReleaseResult> releaseConfirm({required String previewId, String? acceptUnusualFee});

  String generateSeedWords({required int words});

  /// Throws a [YewError] of kind [ErrorKind.input] when the words are not a mnemonic.
  void checkSeedWords({required String seedWords});

  AddressCheck validateAddress({required NetworkId network, required String address});

  String coreVersion();

  // ---- beta7 (CL-14): feature states, Bonsai keys, Falcon multisig. Every file text is parsed
  // by the core only; nothing here carries a secret.

  /// What the wallet's network supports for the block after the last sync (no network): the one
  /// source every screen reads to decide what is offered.
  Future<NetworkFeatures> networkFeatures();

  /// The three post-quantum features for the block after the last sync (no network).
  Future<PqFeatures> pqFeatures();

  /// The own Bonsai keys with their signature counters (empty on mainnet).
  Future<List<BonsaiKeyInfo>> bonsaiKeys();

  /// A new co-signer key: give its `sqf…` address to the other key holders.
  Future<CosignerKeyInfo> multisigNewKey();

  /// The key code to give out now: the same one until a shared address uses it, then a new one.
  Future<CosignerKeyInfo> multisigMyKey();

  /// Make a k-of-n shared address from `sqf…` keys (one of them the wallet's own) and follow it.
  Future<MultisigAccountInfo> multisigCreate({required int k, required List<String> keys, required String label});

  /// Follow the shared address of an account file.
  Future<MultisigAccountInfo> multisigJoin({required String record, required String label, required bool watchOnly});

  Future<List<MultisigAccountInfo>> multisigAccounts();

  /// The account file of [id], to save or share.
  Future<String> multisigExport({required String id});

  /// The account file of [id] was saved: its address may be shown from now on.
  Future<MultisigAccountInfo> multisigFileSaved({required String id});

  /// A new unsigned payment from the shared address [id].
  Future<MultisigDraftInfo> multisigDraftNew({required String id, required String to, required int zat, required bool subtractFee, int? expiryDelta});

  /// A payment file, its coins compared with the chain; a changed coin is refused.
  Future<MultisigDraftInfo> multisigDescribe({required String text});

  Future<MultisigDraftInfo> multisigSign({required String text, String? acceptUnusualFee});

  Future<MultisigDraftInfo> multisigCombine({required List<String> texts});

  Future<SendResult> multisigSend({required String text, String? acceptUnusualFee});

  /// The line shown while the last sync's `pqUnindexed` is set: the server cannot look up
  /// post-quantum addresses, so their balance is unknown, not 0 (yew#38 review).
  String pqUnindexedNote();
}

/// The text to show for any error the bridge throws: a [YewError]'s message verbatim
/// (a gate refusal carries the node's verdict), anything else as-is.
String messageOf(Object error) => error is YewError ? error.message : error.toString();

/// The kind of a bridge error, or `null` for anything else.
ErrorKind? kindOf(Object error) => error is YewError ? error.kind : null;

/// The largest memo a private payment carries, in UTF-8 bytes (Sapling memo field).
const int maxMemoBytes = 512;
