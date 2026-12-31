// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Falcon k-of-n multisig policies (workspace `docs/plans/yellowback-pq-multisig-spec.md` 3 and
//! 4.2). The output is [`crate::script::pq_multisig_script`], the address
//! `keys::encode_pq_multisig`, both of the policy hash; the policy itself is public only once a
//! coin is spent. Rules: ycash6 `src/script/pqmultisig.{h,cpp}`. Spends and the accounts of a
//! wallet are in `crate::multisig_send`.

use thiserror::Error;

use crate::keys;
use crate::params::Network;
use crate::pq::{self, PqKeyId, SCHEME_FN_DSA_512};
use crate::script::{self, MAX_SCRIPT_ELEMENT_SIZE};

/// `MAX_PQ_MULTISIG_KEYS`: the most keys of a policy.
pub const MAX_KEYS: usize = 16;
/// The largest k a standard spend can carry (`pqfeatures.multisig.maxk`).
pub const MAX_STANDARD_K: usize = 5;

/// The most bytes of a draft's container (`maxcontainer` of the node's `pq_multisig_static.json`).
pub const MAX_CONTAINER: usize = 2_097_152;
/// The tag in front of a policy when it is hashed.
pub const POLICY_TAG: &[u8; 16] = b"YcashPQMultisig1";
/// The scriptSig bytes of one signer: signature and key, each in two pushes.
pub const SIGNER_PUSHES_SIZE: usize = 672 + 903;
/// The tag in front of a policy hash when its check code is made.
pub const CHECK_CODE_TAG: &[u8; 21] = b"YcashPQMultisigCheck1";
/// The bits of a check code.
pub const CHECK_CODE_BITS: u32 = 100;
/// The longest account record read. The longest one written is about 1,100 bytes.
pub const MAX_RECORD_SIZE: usize = 8_192;

/// The deepest nesting of an account record: the record, and its list of keys.
pub const MAX_RECORD_DEPTH: usize = 2;

/// How deep the lists and objects of a JSON text are nested, outside its strings. Counted over the
/// bytes: nothing is parsed or allocated.
#[cfg(feature = "wallet")]
fn nesting(text: &str) -> usize {
    let (mut depth, mut deepest) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for b in text.bytes() {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// The text of `source` when it is at most `limit` bytes of UTF-8, else `None`. One byte past the
/// limit is read to see that there is more, never the rest: a pipe or a device has no size to ask
/// for first. For an account file ([`MAX_RECORD_SIZE`]) or the text of a payment.
pub fn read_text_within(
    source: impl std::io::Read,
    limit: usize,
) -> std::io::Result<Option<String>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    source.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}

/// The first byte of a Falcon-512 public key.
const FALCON_KEY_HEADER: u8 = 0x09;
/// A Falcon-512 public key in hex.
const KEY_HEX_LEN: usize = 2 * 897;

/// Why a multisig call refused. The text up to `: ` is the node's RPC error
/// ([`MultisigError::code`]).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[allow(missing_docs)]
pub enum MultisigError {
    /// Policy bytes that are not a policy (the node's script error).
    #[error("PQ_MULTISIG_POLICY")]
    Policy,
    #[error("pqmultisig-n-out-of-range: a shared address has 2 to 16 keys")]
    NOutOfRange,
    #[error("pqmultisig-k-out-of-range: at least 1 key and at most every key must sign")]
    KOutOfRange,
    #[error("pqmultisig-k-not-relayable: at most 5 keys can be asked to sign")]
    KNotRelayable,
    #[error("pqmultisig-duplicate-key")]
    DuplicateKey,
    #[error("pqmultisig-key-scheme: key {0} is not an FN-DSA-512 key")]
    KeyScheme(usize),
    #[error("pqmultisig-key-invalid: key {0}")]
    KeyInvalid(usize),
    #[error("pqmultisig-record-mismatch: {0}")]
    RecordMismatch(&'static str),
    #[error("pqmultisig-unknown-policy: this wallet does not follow that address")]
    UnknownPolicy,
    #[error("pqmultisig-container-malformed: {0}")]
    ContainerMalformed(&'static str),
    #[error("pqmultisig-container-version")]
    ContainerVersion,
    #[error("pqmultisig-container-network: it is for another network")]
    ContainerNetwork,
    #[error("pqmultisig-container-shape: {0}")]
    ContainerShape(&'static str),
    #[error("pqmultisig-container-mismatch: the files are of different transactions")]
    ContainerMismatch,
    #[error("pqmultisig-branch-changed: a network upgrade makes these signatures worthless")]
    BranchChanged,
    #[error("pqmultisig-expired")]
    Expired,
    #[error("pqmultisig-amount-mismatch: the coin {0} is not what the file says")]
    AmountMismatch(String),
    /// Not a refusal of the node's wallet: the node refuses the finished transaction.
    #[error("pqmultisig-mining-reward: the coin {0} is a mining reward, which cannot be paid to an address")]
    MiningReward(String),
    #[error("pqmultisig-amounts-unknown: {0}")]
    AmountsUnknown(String),
    #[error("pqmultisig-no-key: this wallet has none of the keys")]
    NoKey,
    /// Names the `sqf…` address of the key.
    #[error("pqmultisig-signature-invalid: {0}")]
    SignatureInvalid(String),
    #[error("pqmultisig-incomplete: {have} of {need} signatures")]
    Incomplete { have: usize, need: usize },
    #[error("pqmultisig-not-active: shared addresses cannot be used in the next block")]
    NotActive,
    #[error("pqmultisig-too-many-inputs: {0}")]
    TooManyInputs(String),
    #[error("pqmultisig-expirydelta-out-of-range: from 4 to 34560 blocks")]
    ExpiryDelta,
}

impl MultisigError {
    /// The node's error name, without the details.
    pub fn code(&self) -> String {
        let s = self.to_string();
        s.split(": ").next().unwrap_or_default().to_string()
    }
}

/// `PQMultisigPolicy`, serialized `k ‖ n ‖ keyHash_1 .. keyHash_n`: 1 <= k <= n <= [`MAX_KEYS`],
/// hashes strictly ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigPolicy {
    k: u8,
    key_hashes: Vec<[u8; 32]>,
}

/// The size of a push of `n` bytes with its prefix.
fn push_size(n: usize) -> usize {
    n + match n {
        0..=75 => 1,
        76..=255 => 2,
        _ => 3,
    }
}

/// `n`, then `k`, as a wallet may create them.
fn check_counts(k: i64, n: usize) -> Result<u8, MultisigError> {
    if !(2..=MAX_KEYS).contains(&n) {
        return Err(MultisigError::NOutOfRange);
    }
    if k < 1 || k > n as i64 {
        return Err(MultisigError::KOutOfRange);
    }
    if k > MAX_STANDARD_K as i64 {
        return Err(MultisigError::KNotRelayable);
    }
    Ok(k as u8)
}

/// The key hash of an `sqf…` address of `network`, or of a public key in hex.
fn key_hash_of(network: Network, index: usize, entry: &str) -> Result<[u8; 32], MultisigError> {
    let invalid = MultisigError::KeyInvalid(index);
    // Checked first: a long text costs base58 a quadratic time, and `unhex` slices by bytes.
    if !entry.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(invalid);
    }
    if entry.len() == KEY_HEX_LEN {
        let pk = keys::unhex(entry).map_err(|_| invalid.clone())?;
        if pk.first() != Some(&FALCON_KEY_HEADER) {
            return Err(invalid);
        }
        return Ok(pq::key_hash(SCHEME_FN_DSA_512, &pk));
    }
    if entry.len() > 64 {
        return Err(invalid);
    }
    match keys::decode_yec_destination(network, entry) {
        Ok(keys::YecDestination::Pq(id)) if id.scheme == SCHEME_FN_DSA_512 => Ok(id.hash),
        Ok(keys::YecDestination::Pq(_)) => Err(MultisigError::KeyScheme(index)),
        _ => Err(invalid),
    }
}

impl MultisigPolicy {
    /// The policy of `k` signatures by the Falcon keys of these hashes, in any order, within what
    /// a wallet may create: 2 to 16 keys, `k` at most [`MAX_STANDARD_K`].
    pub fn new(k: usize, key_hashes: &[[u8; 32]]) -> Result<MultisigPolicy, MultisigError> {
        let k = check_counts(i64::try_from(k).unwrap_or(i64::MAX), key_hashes.len())?;
        let mut key_hashes = key_hashes.to_vec();
        key_hashes.sort_unstable();
        if key_hashes.windows(2).any(|w| w[0] == w[1]) {
            return Err(MultisigError::DuplicateKey);
        }
        Ok(MultisigPolicy { k, key_hashes })
    }

    /// `pqmultisig_create`: the policy of `k` of the keys `entries`, each an `sqf…` address of
    /// `network` or a public key in hex, in any order.
    pub fn create<S: AsRef<str>>(
        network: Network,
        k: i64,
        entries: &[S],
    ) -> Result<MultisigPolicy, MultisigError> {
        let k = check_counts(k, entries.len())?;
        let hashes = entries
            .iter()
            .enumerate()
            .map(|(i, e)| key_hash_of(network, i + 1, e.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        MultisigPolicy::new(usize::from(k), &hashes)
    }

    /// `ParsePQMultisigPolicy`: refuses a policy that is not well formed. Also reads the ones a
    /// wallet may not create (one key, `k` above [`MAX_STANDARD_K`]).
    pub fn parse(policy: &[u8]) -> Result<MultisigPolicy, MultisigError> {
        let (&[k, n], hashes) = policy
            .split_first_chunk::<2>()
            .ok_or(MultisigError::Policy)?;
        if !(1..=MAX_KEYS).contains(&usize::from(n))
            || !(1..=n).contains(&k)
            || hashes.len() != 32 * usize::from(n)
        {
            return Err(MultisigError::Policy);
        }
        let key_hashes: Vec<[u8; 32]> = hashes.as_chunks::<32>().0.to_vec();
        if key_hashes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(MultisigError::Policy);
        }
        Ok(MultisigPolicy { k, key_hashes })
    }

    /// The signatures a spend needs.
    pub fn k(&self) -> usize {
        usize::from(self.k)
    }

    /// The number of keys.
    pub fn n(&self) -> usize {
        self.key_hashes.len()
    }

    /// The co-signers' key hashes, ascending.
    pub fn key_hashes(&self) -> &[[u8; 32]] {
        &self.key_hashes
    }

    /// The place of a key in the policy.
    pub fn position(&self, key: &PqKeyId) -> Option<usize> {
        (key.scheme == SCHEME_FN_DSA_512)
            .then(|| self.key_hashes.binary_search(&key.hash).ok())
            .flatten()
    }

    /// The serialized policy.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![self.k, self.key_hashes.len() as u8];
        b.extend(self.key_hashes.iter().flatten());
        b
    }

    /// `PQMultisigPolicyHash`: the hash in the output and the address.
    pub fn hash(&self) -> [u8; 32] {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(POLICY_TAG);
        h.update([SCHEME_FN_DSA_512]);
        h.update(self.to_bytes());
        h.finalize().into()
    }

    /// The check code the key holders compare before they use the address: the first
    /// [`CHECK_CODE_BITS`] bits of SHA-256(tag ‖ policy hash) as 20 Crockford base32 characters in
    /// five groups of four. The same for everyone with the same k and keys, another one for any
    /// other k or key set. 100 bits: a key hash needs no key behind it to stand in a policy, so a
    /// second policy with the same code costs only hashes, about 2^100 of them.
    pub fn check_code(&self) -> String {
        use sha2::Digest;
        const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let mut h = sha2::Sha256::new();
        h.update(CHECK_CODE_TAG);
        h.update(self.hash());
        let d: [u8; 32] = h.finalize().into();
        let mut top = [0u8; 16];
        top.copy_from_slice(&d[..16]);
        let bits = u128::from_be_bytes(top) >> (128 - CHECK_CODE_BITS);
        let chars: Vec<u8> = (0..CHECK_CODE_BITS / 5)
            .rev()
            .map(|i| ALPHABET[((bits >> (5 * i)) & 31) as usize])
            .collect();
        let groups: Vec<&str> = (chars.chunks(4))
            .map(|g| std::str::from_utf8(g).expect("ASCII"))
            .collect();
        groups.join("-")
    }

    /// The output script.
    pub fn script(&self) -> Vec<u8> {
        script::pq_multisig_script(&self.hash())
    }

    /// The `sqk…` address.
    pub fn address(&self, network: Network) -> String {
        keys::encode_pq_multisig(network, &self.hash())
    }

    /// The `sqf…` address of the key at `index`; empty when there is none.
    pub fn key_address(&self, network: Network, index: usize) -> String {
        let id = |hash: &[u8; 32]| PqKeyId {
            scheme: SCHEME_FN_DSA_512,
            hash: *hash,
        };
        self.key_hashes
            .get(index)
            .and_then(|h| keys::encode_pq_yec(network, &id(h)))
            .unwrap_or_default()
    }

    /// The scriptSig size of a spend, exact.
    pub fn script_sig_size(&self) -> usize {
        SIGNER_PUSHES_SIZE * self.k() + push_size(2 + 32 * self.n())
    }

    /// The scriptSig of a spend: `(sig ‖ hashtype, public key)` of the k signers, ascending by
    /// their place in the policy.
    pub fn script_sig(&self, signers: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut s = Vec::with_capacity(self.script_sig_size());
        for (sig, pk) in signers {
            for part in [sig, pk] {
                for chunk in part.chunks(MAX_SCRIPT_ELEMENT_SIZE) {
                    script::push_data(&mut s, chunk);
                }
            }
        }
        script::push_data(&mut s, &self.to_bytes());
        s
    }

    /// The JSON record (`ycash-pqmultisig`) co-signers keep: without it the coins cannot be spent.
    pub fn to_record(&self, network: Network) -> String {
        let keys: Vec<String> = (0..self.n())
            .map(|i| format!("\"{}\"", self.key_address(network, i)))
            .collect();
        format!(
            "{{\"type\":\"ycash-pqmultisig\",\"version\":1,\"network\":\"{}\",\"scheme\":2,\"k\":{},\"n\":{},\"keys\":[{}],\"address\":\"{}\"}}",
            network.chain_name(),
            self.k,
            self.n(),
            keys.join(","),
            self.address(network)
        )
    }

    /// The policy of a record of `network`: exactly the record's fields, the keys in policy order,
    /// and the address the policy's own.
    #[cfg(feature = "wallet")]
    pub fn from_record(network: Network, record: &str) -> Result<MultisigPolicy, MultisigError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Record {
            r#type: String,
            version: i64,
            network: String,
            scheme: i64,
            k: serde_json::Number,
            n: i64,
            keys: Vec<String>,
            address: String,
        }
        let bad = MultisigError::RecordMismatch;
        if record.len() > MAX_RECORD_SIZE {
            return Err(bad("it is too long"));
        }
        // serde reads a struct from a JSON list too
        if !record.trim_start().starts_with('{') {
            return Err(bad("not an account file"));
        }
        if nesting(record) > MAX_RECORD_DEPTH {
            return Err(bad("it is nested too deep"));
        }
        let r: Record = serde_json::from_str(record).map_err(|_| bad("not an account file"))?;
        // a whole number above the 64-bit signed range is a k out of range, as for the node; a
        // number that is not whole is no k at all
        let above = || r.k.as_u64().map(|_| i64::MAX);
        let k = (r.k.as_i64().or_else(above)).ok_or(bad("not an account file"))?;
        if r.r#type != "ycash-pqmultisig" || r.version != 1 || r.scheme != 2 {
            return Err(bad("another type, version or scheme"));
        }
        if r.network != network.chain_name() {
            return Err(bad("it is for another network"));
        }
        if usize::try_from(r.n) != Ok(r.keys.len()) {
            return Err(bad("n is not the number of keys"));
        }
        let policy = MultisigPolicy::create(network, k, &r.keys)?;
        if (0..policy.n()).any(|i| policy.key_address(network, i) != r.keys[i]) {
            return Err(bad("the keys are not in order"));
        }
        if policy.address(network) != r.address {
            return Err(bad("the address is not the one of these keys"));
        }
        Ok(policy)
    }
}

/// The policy of a scriptSig that has the form of a relayed multisig spend: `4k + 1` pushes, the
/// last one a policy. Nothing is verified.
pub fn script_sig_policy(script_sig: &[u8]) -> Option<MultisigPolicy> {
    let pushes = script::pushes(script_sig)?;
    let policy = MultisigPolicy::parse(pushes.last()?).ok()?;
    (pushes.len() == 4 * policy.k() + 1).then_some(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const NETWORKS: [(&str, Network); 3] = [
        ("main", Network::Mainnet),
        ("test", Network::Testnet),
        ("regtest", Network::Regtest),
    ];

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/pq_multisig_static.json")).unwrap()
    }

    fn b(v: &Value) -> Vec<u8> {
        keys::unhex(v.as_str().unwrap()).unwrap()
    }

    fn network(v: &Value) -> Network {
        NETWORKS
            .iter()
            .find(|(n, _)| v["network"] == *n)
            .expect("a network")
            .1
    }

    fn code<T: std::fmt::Debug>(r: Result<T, MultisigError>) -> String {
        r.err().map(|e| e.code()).unwrap_or_default()
    }

    #[test]
    fn policies() {
        let v = vectors();
        assert_eq!(
            v["constants"]["policytag"].as_str().unwrap().as_bytes(),
            POLICY_TAG
        );
        let (mut replayed, mut refused) = (0, 0);
        for p in v["policies"].as_array().unwrap() {
            replayed += 1;
            let name = &p["name"];
            let policy = MultisigPolicy::parse(&b(&p["policy"])).unwrap();
            assert_eq!(policy.k() as u64, p["k"].as_u64().unwrap(), "{name}");
            assert_eq!(policy.n() as u64, p["n"].as_u64().unwrap(), "{name}");
            assert_eq!(policy.to_bytes(), b(&p["policy"]), "{name}");
            assert_eq!(policy.hash()[..], b(&p["policyhash"]), "{name}");
            assert_eq!(policy.script(), b(&p["script"]), "{name}");
            assert_eq!(
                policy.script_sig_size() as u64,
                p["scriptsig_size"].as_u64().unwrap(),
                "{name}"
            );
            let hashes: Vec<[u8; 32]> = (p["keyhashes"].as_array().unwrap().iter())
                .map(|h| b(h).try_into().unwrap())
                .collect();
            let made = MultisigPolicy::new(policy.k(), &hashes);
            assert_eq!(code(made.clone()), p["create_error"], "{name}");
            if let Ok(made) = made {
                assert_eq!(made, policy, "{name}");
            }
            for (n, network) in NETWORKS {
                assert_eq!(policy.address(network), p["addresses"][n], "{name}");
            }
            if let Some(r) = p.get("record") {
                let text = policy.to_record(Network::Mainnet);
                assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), *r, "{name}");
            }
            for (i, h) in policy.key_hashes().iter().enumerate() {
                let id = |scheme| PqKeyId { scheme, hash: *h };
                assert_eq!(policy.position(&id(2)), Some(i));
                assert_eq!(policy.position(&id(1)), None);
            }
        }
        for p in v["invalid_policies"].as_array().unwrap() {
            refused += 1;
            assert_eq!(
                code(MultisigPolicy::parse(&b(&p["policy"]))),
                p["error"],
                "{}",
                p["reason"]
            );
        }
        assert_eq!((replayed, refused), (13, 16));
    }

    /// Every size of the specification's table 3.4, on a scriptSig that is built.
    #[test]
    fn script_sig_sizes() {
        for n in 1..=MAX_KEYS {
            for k in 1..=n.min(6) {
                let policy = MultisigPolicy {
                    k: k as u8,
                    key_hashes: (0..n).map(|i| [i as u8; 32]).collect(),
                };
                let signer = (&[1u8; 667][..], &[2u8; 897][..]);
                let s = policy.script_sig(&vec![signer; k]);
                assert_eq!(s.len(), policy.script_sig_size(), "{k}-of-{n}");
                assert_eq!(script_sig_policy(&s), Some(policy), "{k}-of-{n}");
            }
        }
    }

    /// The check code is one of k and the key set: 100 bits as 20 Crockford base32 characters in
    /// five groups; any order of the keys gives the same code, any other k, n or key another one;
    /// and it is a pinned value, so a wallet of another version shows the same characters.
    #[test]
    fn check_codes() {
        use sha2::Digest;
        const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let key = |b: u8| [b; 32];
        let p = MultisigPolicy::new(2, &[key(1), key(2), key(3)]).unwrap();
        let code = p.check_code();
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 5);
        assert!(groups
            .iter()
            .all(|g| g.len() == 4 && g.chars().all(|c| ALPHABET.contains(c))));
        // 20 characters of 5 bits: exactly the first 100 bits of the digest, none dropped
        assert_eq!(CHECK_CODE_BITS, 100);
        let mut h = sha2::Sha256::new();
        h.update(CHECK_CODE_TAG);
        h.update(p.hash());
        let d: [u8; 32] = h.finalize().into();
        let decoded = (code.chars().filter(|c| *c != '-'))
            .fold(0u128, |v, c| (v << 5) | ALPHABET.find(c).unwrap() as u128);
        let mut top = [0u8; 16];
        top.copy_from_slice(&d[..16]);
        assert_eq!(decoded, u128::from_be_bytes(top) >> 28);
        let shuffled = MultisigPolicy::new(2, &[key(3), key(1), key(2)]).unwrap();
        assert_eq!(shuffled.check_code(), code);
        // another k, another n, any one key changed
        let mut others = vec![
            MultisigPolicy::new(1, &[key(1), key(2), key(3)]).unwrap(),
            MultisigPolicy::new(3, &[key(1), key(2), key(3)]).unwrap(),
            MultisigPolicy::new(2, &[key(1), key(2), key(3), key(4)]).unwrap(),
            MultisigPolicy::new(2, &[key(1), key(2)]).unwrap(),
        ];
        for changed in 0..3 {
            let mut keys = [key(1), key(2), key(3)];
            keys[changed][31] ^= 1;
            others.push(MultisigPolicy::new(2, &keys).unwrap());
        }
        let mut seen = std::collections::HashSet::from([code.clone()]);
        for o in &others {
            assert!(seen.insert(o.check_code()), "{}", o.check_code());
        }
        assert_eq!(code, "JJ02-AGP9-QXWA-14WD-SXEP");
    }

    #[test]
    fn creates() {
        let mut replayed = 0;
        for c in vectors()["creates"].as_array().unwrap() {
            replayed += 1;
            let entries: Vec<&str> = (c["entries"].as_array().unwrap().iter())
                .map(|e| e.as_str().unwrap())
                .collect();
            let r = MultisigPolicy::create(network(c), c["k"].as_i64().unwrap(), &entries);
            assert_eq!(code(r.clone()), c["error"], "{}", c["name"]);
            if let Ok(p) = r {
                assert_eq!(p.address(network(c)), c["address"], "{}", c["name"]);
            }
        }
        assert_eq!(replayed, 26);
        // text that is no address at all: refused, never a panic
        let long = "1".repeat(100_000);
        let wide = "é".repeat(KEY_HEX_LEN / 2);
        for bad in ["é", " ", "\0", &long, &wide, &"zz".repeat(897)] {
            let r = MultisigPolicy::create(Network::Regtest, 1, &[bad, bad]);
            assert_eq!(code(r), "pqmultisig-key-invalid");
        }
        for k in [i64::MIN, -1, i64::MAX] {
            let r = MultisigPolicy::create(Network::Regtest, k, &["", ""]);
            assert_eq!(code(r), "pqmultisig-k-out-of-range");
        }
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn records() {
        let v = vectors();
        let mut replayed = 0;
        for r in v["records"].as_array().unwrap() {
            replayed += 1;
            let text = r["record"].to_string();
            let p = MultisigPolicy::from_record(network(r), &text);
            assert_eq!(code(p.clone()), r["error"], "{}", r["name"]);
            if let Ok(p) = p {
                let back = MultisigPolicy::from_record(network(r), &p.to_record(network(r)));
                assert_eq!(back, Ok(p));
            }
        }
        assert_eq!(replayed, 18);
        let good = v["records"][0]["record"].to_string();
        let read = |t: &str| code(MultisigPolicy::from_record(Network::Mainnet, t));
        assert_eq!(read(&format!(" {good}\n")), "");
        let list = r#"["ycash-pqmultisig",1,"main",2,2,3,["a","b","c"],"d"]"#;
        let deep = "[".repeat(5_000);
        let long = format!("{good}{}", " ".repeat(MAX_RECORD_SIZE));
        // k above the signed 64-bit range: the same answer as for the largest signed number
        for k in [
            "9223372036854775807",
            "9223372036854775808",
            "18446744073709551615",
        ] {
            let big = good.replacen("\"k\":2", &format!("\"k\":{k}"), 1);
            assert_eq!(read(&big), "pqmultisig-k-out-of-range", "{k}");
        }
        let exp = good.replacen("\"k\":2", "\"k\":2e0", 1);
        assert_eq!(read(&exp), "pqmultisig-record-mismatch");
        for bad in [
            "",
            "{}",
            "null",
            list,
            &deep,
            &long,
            &format!("{good}{good}"),
            &good.replacen("\"k\":2", "\"k\":2,\"k\":2", 1),
            &good.replacen("\"k\":2", "\"k\":2.0", 1),
            &good.replacen("\"n\":3", "\"n\":-3", 1),
            &good.replacen("\"version\":1", "\"version\":true", 1),
        ] {
            assert_eq!(read(bad), "pqmultisig-record-mismatch", "{bad:.80}");
        }
    }

    /// The limits a shell applies before an account file is parsed: its size while it is read, and
    /// its nesting.
    #[cfg(feature = "wallet")]
    #[test]
    fn a_record_is_bounded_before_it_is_parsed() {
        /// Bytes without end; reading far past a limit is an error.
        struct Endless(usize);
        impl std::io::Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += buf.len();
                if self.0 > 4 * MAX_RECORD_SIZE {
                    return Err(std::io::Error::other("read past the limit"));
                }
                buf.fill(b' ');
                Ok(buf.len())
            }
        }
        assert_eq!(read_text_within(Endless(0), MAX_RECORD_SIZE).unwrap(), None);
        let exact = vec![b' '; MAX_RECORD_SIZE];
        let read = |b: &[u8]| read_text_within(b, MAX_RECORD_SIZE).unwrap();
        assert_eq!(read(&exact).map(|t| t.len()), Some(MAX_RECORD_SIZE));
        assert_eq!(read(&[&exact[..], b" "].concat()), None);
        assert_eq!(read(&[0xff, 0xfe]), None);
        assert_eq!(read(b"{}").as_deref(), Some("{}"));

        let v = vectors();
        let good = v["records"][0]["record"].to_string();
        assert_eq!(nesting(&good), MAX_RECORD_DEPTH);
        let read = |t: &str| MultisigPolicy::from_record(Network::Mainnet, t);
        assert!(read(&good).is_ok());
        let deep = Err(MultisigError::RecordMismatch("it is nested too deep"));
        let other = Err(MultisigError::RecordMismatch("not an account file"));
        // in a known field, in an unknown one, in the keys
        assert_eq!(read(&good.replacen("\"k\":2", "\"k\":[[2]]", 1)), deep);
        assert_eq!(
            read(&good.replacen("\"k\":2", "\"k\":2,\"x\":{\"y\":{}}", 1)),
            deep
        );
        assert_eq!(read(&good.replacen("\"keys\":[", "\"keys\":[[],", 1)), deep);
        assert_eq!(
            read(&format!(
                "{{\"a\":{}1{}}}",
                "[".repeat(4_000),
                "]".repeat(4_000)
            )),
            deep
        );
        // a bracket inside a string is no nesting; what is wrong there is found by the parser
        assert_eq!(
            read(&good.replacen("\"main\"", "\"[[[{{{\\\"[[\"", 1)).map(|_| ()),
            Err(MultisigError::RecordMismatch("it is for another network"))
        );
        assert_eq!(read(&good.replacen("\"k\":2", "\"k\":[2]", 1)), other);
        assert_eq!(nesting("\"[\\\\\"[[["), 3);
    }

    #[test]
    fn script_sig_form() {
        assert_eq!(script_sig_policy(&[]), None);
        assert_eq!(script_sig_policy(&[0x51]), None);
        let policy = MultisigPolicy::new(1, &[[1; 32], [2; 32]]).unwrap();
        let mut s = policy.script_sig(&[(&[1; 667], &[2; 897])]);
        assert_eq!(script_sig_policy(&s), Some(policy));
        s.insert(0, 0x51);
        assert_eq!(script_sig_policy(&s), None);
    }
}
