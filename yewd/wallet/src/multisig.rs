// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Falcon multisig on yewd (beta7 CL-19; workspace `docs/plans/yellowback-pq-multisig-spec.md`
//! 4.3, 4.4): the ten `pqmultisig_*` calls by ycash6's names, arguments, result shapes and error
//! names (`src/rpc/pqmultisig.cpp`, `src/wallet/rpcpqmultisig.cpp`). The container, the policy
//! and the checks are the YEW core's (`yew_core::multisig`, `yew_core::multisig_send`); the wallet
//! keeps the followed policies (their scripts watched, as ycashd watches them) and the co-signer
//! key hashes, the signer the keys (`yewd_signer::multisig`).

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::Digest;
use yew_core::multisig::{MultisigError, MultisigPolicy, MAX_KEYS};
use yew_core::multisig_send::{
    output_address, MultisigDraft, MultisigDraftView, NextBlock, DEFAULT_EXPIRY_DELTA,
    EXPIRY_DELTA_RANGE, MAGIC, MAX_KEY_SEARCH, VERSION,
};
use yew_core::params::Network;
use yew_core::pq::{PqKeyId, SCHEME_FN_DSA_512};
use yew_core::tx::{OutPoint, Transaction, TxIn, TxOut};
use yewd_proto::{refuse, CosignerKeysRequest, MultisigSignRequest, Request, Response};

use crate::build::signer_error;
use crate::json::{amount_from_json, J};
use crate::node::{self, Node};
use crate::rpc::{invalid, param, parse_taddr_script};
use crate::state::MultisigRec;
use crate::{code, txid_hex, RpcError, Wallet};

/// The calls, ycash6's table order (node part, then wallet part).
pub const SERVED: &[&str] = &[
    "pqmultisig_create",
    "pqmultisig_decode",
    "pqmultisig_combine",
    "pqmultisig_finalize",
    "pqmultisig_newkey",
    "pqmultisig_getkey",
    "pqmultisig_import",
    "pqmultisig_list",
    "pqmultisig_newtx",
    "pqmultisig_sign",
];

/// `PQ_KEYSEARCH_DEFAULT`.
const KEYSEARCH_DEFAULT: i64 = 100;

fn ms(e: MultisigError) -> RpcError {
    RpcError::new(code::INVALID_PARAMETER, e.to_string())
}

fn misc(m: &str, usage: &str, p: &[Value], min: usize, max: usize) -> Result<(), RpcError> {
    if p.len() < min || p.len() > max {
        return Err(RpcError::new(code::MISC_ERROR, format!("{m} {usage}")));
    }
    Ok(())
}

fn network_byte(n: Network) -> u8 {
    match n {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

fn compact(b: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => b.push(n as u8),
        0xfd..=0xffff => {
            b.push(0xfd);
            b.extend((n as u16).to_le_bytes());
        }
        _ => {
            b.push(0xfe);
            b.extend((n as u32).to_le_bytes());
        }
    }
}

/// The next block as the node reports it, and whether the node has the multisig forms
/// (`getblockchaininfo.pqfeatures.multisig`).
struct Chain {
    next: NextBlock,
    forms: bool,
    /// The activation heights above the next block.
    upgrades: Vec<u64>,
}

async fn chain(node: &dyn Node) -> Result<Chain, RpcError> {
    let info = node::call(node, "getblockchaininfo", serde_json::json!([])).await?;
    let height = info["blocks"].as_u64().unwrap_or(0) + 1;
    let branch_id = info["consensus"]["nextblock"]
        .as_str()
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .ok_or_else(|| {
            RpcError::new(
                code::MISC_ERROR,
                "yewd: the node reports no consensus.nextblock",
            )
        })?;
    let m = &info["pqfeatures"]["multisig"];
    let upgrades = (info["upgrades"].as_object().into_iter().flatten())
        .filter_map(|(_, u)| u["activationheight"].as_u64())
        .filter(|&h| h > height)
        .collect();
    Ok(Chain {
        next: NextBlock {
            height,
            branch_id,
            multisig: m["nextblock"].as_bool() == Some(true),
        },
        forms: m.is_object(),
        upgrades,
    })
}

/// `RequireForms`.
fn require_forms(c: &Chain) -> Result<(), RpcError> {
    if !c.forms {
        return Err(invalid(
            "pqmultisig-not-active: this node is built without Falcon multisig addresses",
        ));
    }
    Ok(())
}

/// A Falcon multisig recipient of `z_sendmany` or `z_mergetoaddress` (ycashd
/// `EnsurePQRecipientPayable`): its script, refused while multisig is not usable at the next block;
/// `None` when `a` is not a multisig address or the node has no multisig forms (ycashd then reads
/// no such address).
pub(crate) async fn multisig_recipient(
    node: &dyn Node,
    network: yew_core::params::Network,
    a: &str,
) -> Result<Option<Vec<u8>>, RpcError> {
    let Ok(h) = yew_core::keys::parse_pq_multisig_address(network, a) else {
        return Ok(None);
    };
    let c = chain(node).await?;
    if !c.forms {
        return Ok(None);
    }
    if !c.next.multisig {
        return Err(RpcError::new(
            code::INVALID_ADDRESS_OR_KEY,
            "pq-multisig-not-yet: a Falcon multisig address can be paid only once multisig is usable at the next block",
        ));
    }
    Ok(Some(yew_core::script::pq_multisig_script(&h)))
}

/// `RequireUsable`.
fn require_usable(c: &Chain) -> Result<(), RpcError> {
    if !c.next.multisig {
        return Err(invalid(format!(
            "pqmultisig-not-active: Falcon multisig is not usable at the next block ({})",
            c.next.height
        )));
    }
    Ok(())
}

/// `CheckBranchAndExpiry`.
fn check_branch_and_expiry(v: &MultisigDraftView, next: &NextBlock) -> Result<(), RpcError> {
    if v.branch_id != next.branch_id {
        return Err(invalid(format!(
            "pqmultisig-branch-changed: the signatures use branch ID {:08x}, the next block {:08x}",
            v.branch_id, next.branch_id
        )));
    }
    if v.expiry_height != 0 && u64::from(v.expiry_height) < next.height {
        return Err(invalid(format!(
            "pqmultisig-expired: expiry height {}, next block {}",
            v.expiry_height, next.height
        )));
    }
    Ok(())
}

fn read(network: Network, v: &Value) -> Result<MultisigDraft, RpcError> {
    let text = v.as_str().ok_or_else(|| {
        invalid("pqmultisig-container-malformed: a container is a string of base64")
    })?;
    MultisigDraft::from_text(network, text).map_err(ms)
}

fn place_hash(policy: &MultisigPolicy, place: usize) -> [u8; 32] {
    policy.key_hashes()[place]
}

/// `CheckAmounts`: "checked" when the node has every coin unspent (chain or mempool) with the
/// container's amount and the policy's script, "unknown" when one is not found;
/// `pqmultisig-amount-mismatch` for one that differs.
async fn check_amounts(node: &dyn Node, v: &MultisigDraftView) -> Result<&'static str, RpcError> {
    let script = v.policy.script();
    let mut all = true;
    for (i, (op, amount)) in v.inputs.iter().enumerate() {
        let c = crate::build::node_coin(node, op).await?;
        match c {
            None => all = false,
            Some(c) if c.value != *amount || c.script != script => {
                return Err(invalid(format!(
                    "pqmultisig-amount-mismatch: input {i}, {}:{}, holds {} at another script or amount",
                    txid_hex(&op.txid),
                    op.n,
                    crate::rpc::format_money(c.value)
                )))
            }
            Some(_) => {}
        }
    }
    Ok(if all { "checked" } else { "unknown" })
}

fn have(v: &MultisigDraftView) -> usize {
    v.signers.len()
}

/// `Summary`.
fn summary(network: Network, v: &MultisigDraftView, amounts: &str) -> J {
    let inputs = (v.inputs.iter())
        .map(|(op, a)| {
            J::obj()
                .with("txid", J::Str(txid_hex(&op.txid)))
                .with("vout", J::Int(op.n.into()))
                .with("amount", J::Amount(*a))
        })
        .collect();
    let outputs = (v.outputs.iter())
        .map(|o| {
            J::obj()
                .with("address", J::Str(output_address(network, &o.script_pubkey)))
                .with("scriptPubKey", J::Str(hex::encode(&o.script_pubkey)))
                .with("amount", J::Amount(o.value))
                .with("ismultisigchange", J::Bool(v.is_change(o)))
        })
        .collect();
    let mut places: Vec<(usize, bool)> = (v.signers.iter().map(|&p| (p, true)))
        .chain(v.invalid_signers.iter().map(|&p| (p, false)))
        .collect();
    places.sort();
    let signers = (places.iter())
        .map(|&(p, ok)| {
            J::obj()
                .with("key", J::Str(v.policy.key_address(network, p)))
                .with("valid", J::Bool(ok))
        })
        .collect();
    let fee =
        v.inputs.iter().map(|i| i.1).sum::<i64>() - v.outputs.iter().map(|o| o.value).sum::<i64>();
    J::obj()
        .with("version", J::Int(VERSION.into()))
        .with("network", J::Str(network.chain_name().into()))
        .with("branchid", J::Str(format!("{:08x}", v.branch_id)))
        .with("address", J::Str(v.policy.address(network)))
        .with("k", J::Int(v.policy.k() as i64))
        .with("n", J::Int(v.policy.n() as i64))
        .with("inputs", J::Arr(inputs))
        .with("outputs", J::Arr(outputs))
        .with("fee", J::Amount(fee))
        .with("expiryheight", J::Int(v.expiry_height.into()))
        .with("signers", J::Arr(signers))
        .with("have", J::Int(have(v) as i64))
        .with("need", J::Int(v.policy.k() as i64))
        .with("complete", J::Bool(v.complete()))
        .with("amounts", J::Str(amounts.into()))
}

/// `PQMultisigSpendInputSize`: one input that spends a coin of a `k`-of-`n` address.
fn spend_input_size(policy: &MultisigPolicy) -> usize {
    let s = policy.script_sig_size();
    let mut v = Vec::new();
    compact(&mut v, s);
    36 + v.len() + s + 4
}

/// A txid in display hex to its bytes ([`txid_hex`] reversed).
fn parse_txid(s: &str) -> Option<[u8; 32]> {
    let mut b: [u8; 32] = hex::decode(s).ok()?.try_into().ok()?;
    b.reverse();
    Some(b)
}

fn key_hash(pk: &[u8]) -> [u8; 32] {
    yew_core::pq::key_hash(SCHEME_FN_DSA_512, pk)
}

impl Wallet {
    pub(crate) async fn multisig_call(
        &mut self,
        node: &dyn Node,
        method: &str,
        p: &[Value],
    ) -> Result<J, RpcError> {
        let c = chain(node).await?;
        require_forms(&c)?;
        match method {
            "pqmultisig_create" => self.pqmultisig_create(p),
            "pqmultisig_decode" => self.pqmultisig_decode(node, p).await,
            "pqmultisig_combine" => self.pqmultisig_combine(p),
            "pqmultisig_finalize" => self.pqmultisig_finalize(node, &c, p).await,
            "pqmultisig_newkey" => self.pqmultisig_newkey(p),
            "pqmultisig_getkey" => self.pqmultisig_getkey(p),
            "pqmultisig_import" => self.pqmultisig_import(node, p).await,
            "pqmultisig_list" => self.pqmultisig_list(p),
            "pqmultisig_newtx" => self.pqmultisig_newtx(node, &c, p).await,
            "pqmultisig_sign" => self.pqmultisig_sign(node, &c, p).await,
            _ => Err(RpcError::new(code::METHOD_NOT_FOUND, "Method not found")),
        }
    }

    /// `pqmultisig_create k ["key",...]`.
    fn pqmultisig_create(&self, p: &[Value]) -> Result<J, RpcError> {
        misc("pqmultisig_create", "k [\"key\",...]", p, 2, 2)?;
        if !p[0].is_number() {
            return Err(RpcError::new(code::TYPE_ERROR, "k is a number"));
        }
        let keys = p[1]
            .as_array()
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "keys is an array"))?;
        let k = p[0].as_i64().unwrap_or(-1);
        let entries = (keys.iter())
            .map(|e| {
                e.as_str()
                    .ok_or_else(|| invalid("pqmultisig-key-invalid: a key is a string"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policy = MultisigPolicy::create(self.network, k, &entries).map_err(ms)?;
        let record: Value = serde_json::from_str(&policy.to_record(self.network))
            .map_err(|e| RpcError::new(code::INTERNAL_ERROR, e.to_string()))?;
        Ok(J::obj()
            .with("address", J::Str(policy.address(self.network)))
            .with("policyhash", J::Str(hex::encode(policy.hash())))
            .with("scriptPubKey", J::Str(hex::encode(policy.script())))
            .with("scheme", J::Int(SCHEME_FN_DSA_512.into()))
            .with("k", J::Int(policy.k() as i64))
            .with("n", J::Int(policy.n() as i64))
            .with("keys", J::Raw(record["keys"].to_string()))
            .with("record", J::Raw(record.to_string()))
            .with("spendsize", J::Int(spend_input_size(&policy) as i64)))
    }

    /// `pqmultisig_decode "container"`.
    async fn pqmultisig_decode(&self, node: &dyn Node, p: &[Value]) -> Result<J, RpcError> {
        misc("pqmultisig_decode", "\"container\"", p, 1, 1)?;
        let v = read(self.network, &p[0])?.view();
        let amounts = check_amounts(node, &v).await?;
        Ok(summary(self.network, &v, amounts))
    }

    /// `pqmultisig_combine ["container",...]`.
    fn pqmultisig_combine(&self, p: &[Value]) -> Result<J, RpcError> {
        misc("pqmultisig_combine", "[\"container\",...]", p, 1, 1)?;
        let all = p[0]
            .as_array()
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "containers is an array"))?
            .iter()
            .map(|t| read(self.network, t))
            .collect::<Result<Vec<_>, _>>()?;
        let out = MultisigDraft::combine_all(&all).map_err(ms)?;
        let v = out.view();
        Ok(J::obj()
            .with("container", J::Str(out.to_text()))
            .with("have", J::Int(have(&v) as i64))
            .with("need", J::Int(v.policy.k() as i64))
            .with("complete", J::Bool(v.complete())))
    }

    /// `pqmultisig_finalize "container" ( send )`.
    async fn pqmultisig_finalize(
        &self,
        node: &dyn Node,
        c: &Chain,
        p: &[Value],
    ) -> Result<J, RpcError> {
        misc("pqmultisig_finalize", "\"container\" ( send )", p, 1, 2)?;
        let d = read(self.network, &p[0])?;
        let send = match param(p, 1) {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "Expected type bool")),
        };
        if send && !c.next.multisig {
            return Err(invalid(
                "pqmultisig-not-active: Falcon multisig is not usable at the next block",
            ));
        }
        let v = d.view();
        check_branch_and_expiry(&v, &c.next)?;
        check_amounts(node, &v).await?;
        let raw = d.finalize(&c.next).map_err(|e| match e {
            MultisigError::SignatureInvalid(_) => RpcError::new(
                code::TRANSACTION_ERROR,
                format!("{e}: an input fails the script check"),
            ),
            e => ms(e),
        })?;
        let (_, id) = Transaction::parse(&raw)
            .map_err(|e| RpcError::new(code::INTERNAL_ERROR, e.to_string()))?;
        let hexs = hex::encode(&raw);
        if send {
            node::call(node, "sendrawtransaction", serde_json::json!([hexs])).await?;
        }
        Ok(J::obj()
            .with("hex", J::Str(hexs))
            .with("txid", J::Str(txid_hex(&id)))
            .with("size", J::Int(raw.len() as i64))
            .with("complete", J::Bool(true))
            .with("sent", J::Bool(send)))
    }

    /// The public keys of the co-signer keys `from .. from + count`, from the signer.
    fn cosigner_keys(&self, from: u32, count: u32) -> Result<Vec<Vec<u8>>, RpcError> {
        match self
            .signer
            .request(Request::CosignerKeys(CosignerKeysRequest { from, count }))
        {
            Ok(Response::CosignerKeys(keys)) if keys.len() == count as usize => keys
                .iter()
                .map(|k| {
                    hex::decode(k).map_err(|e| RpcError::new(code::INTERNAL_ERROR, e.to_string()))
                })
                .collect(),
            other => Err(signer_error(other)),
        }
    }

    fn key_object(&self, hash: &[u8; 32], pk: &[u8]) -> J {
        let id = PqKeyId {
            scheme: SCHEME_FN_DSA_512,
            hash: *hash,
        };
        J::obj()
            .with(
                "address",
                J::Str(yew_core::keys::encode_pq_yec(self.network, &id).unwrap_or_default()),
            )
            .with("scheme", J::Int(SCHEME_FN_DSA_512.into()))
            .with("pubkey", J::Str(hex::encode(pk)))
            .with("keyhash", J::Str(hex::encode(hash)))
    }

    /// `pqmultisig_newkey`.
    fn pqmultisig_newkey(&mut self, p: &[Value]) -> Result<J, RpcError> {
        misc("pqmultisig_newkey", "", p, 0, 0)?;
        self.ensure_unlocked()?;
        let index = self.st.cosigners.next;
        let pk = self.cosigner_keys(index, 1)?.remove(0);
        let hash = key_hash(&pk);
        self.st.cosigners.hashes.insert(index, hex::encode(hash));
        self.st.cosigners.pks.insert(index, hex::encode(&pk));
        self.st.cosigners.next = index + 1;
        self.add_cosigner_keys()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        self.save()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        Ok(self
            .key_object(&hash, &pk)
            .with("index", J::Int(index.into())))
    }

    fn cosigner_index(&self, hash: &[u8; 32]) -> Option<u32> {
        let h = hex::encode(hash);
        (self.st.cosigners.hashes.iter()).find_map(|(i, x)| (*x == h).then_some(*i))
    }

    /// `pqmultisig_getkey "address"`.
    fn pqmultisig_getkey(&self, p: &[Value]) -> Result<J, RpcError> {
        misc("pqmultisig_getkey", "\"address\"", p, 1, 1)?;
        let a = p[0].as_str().unwrap_or_default();
        let id = yew_core::keys::parse_pq_yec_address(self.network, a).map_err(|_| {
            invalid("pqmultisig-key-invalid: not a post-quantum address of this network")
        })?;
        if id.scheme != SCHEME_FN_DSA_512 {
            return Err(invalid(
                "pqmultisig-key-scheme: a multisig key is FN-DSA-512 (\"sqf…\")",
            ));
        }
        let index = self.cosigner_index(&id.hash).ok_or_else(|| {
            invalid(format!(
                "pqmultisig-no-key: this wallet does not hold the key of {a}"
            ))
        })?;
        let pk = self.cosigner_keys(index, 1)?.remove(0);
        Ok(self.key_object(&id.hash, &pk))
    }

    /// The places of `policy` whose key is one of this wallet's co-signer keys.
    fn seats(&self, policy: &MultisigPolicy) -> Vec<usize> {
        (0..policy.n())
            .filter(|&i| self.cosigner_index(&place_hash(policy, i)).is_some())
            .collect()
    }

    fn key_list(&self, policy: &MultisigPolicy, only: Option<&[usize]>) -> J {
        let all: Vec<usize> = (0..policy.n()).collect();
        J::Arr(
            (only.unwrap_or(&all).iter())
                .map(|&i| J::Str(policy.key_address(self.network, i)))
                .collect(),
        )
    }

    /// `SearchPQCosignerSeats`: the co-signer keys `0 .. next + keysearch` compared with the
    /// policy; a key found counts as handed out. `None` when the signer is locked.
    fn search_seats(
        &mut self,
        policy: &MultisigPolicy,
        keysearch: u32,
    ) -> Result<Option<usize>, RpcError> {
        let end = self.st.cosigners.next.saturating_add(keysearch);
        let missing: Vec<u32> = (0..end)
            .filter(|i| !self.st.cosigners.hashes.contains_key(i))
            .collect();
        if let (Some(&from), Some(&to)) = (missing.first(), missing.last()) {
            let keys = match self
                .signer
                .request(Request::CosignerKeys(CosignerKeysRequest {
                    from,
                    count: to - from + 1,
                })) {
                Ok(Response::Refused(r)) if r.code == refuse::LOCKED => return Ok(None),
                Ok(Response::CosignerKeys(k)) => k,
                other => return Err(signer_error(other)),
            };
            for (i, k) in keys.iter().enumerate() {
                let pk = hex::decode(k)
                    .map_err(|e| RpcError::new(code::INTERNAL_ERROR, e.to_string()))?;
                self.st
                    .cosigners
                    .hashes
                    .insert(from + i as u32, hex::encode(key_hash(&pk)));
                self.st.cosigners.pks.insert(from + i as u32, k.clone());
            }
        }
        let mut found = 0;
        for place in 0..policy.n() {
            if let Some(i) = self.cosigner_index(&place_hash(policy, place)) {
                found += 1;
                self.st.cosigners.next = self.st.cosigners.next.max(i + 1);
            }
        }
        // the hashes kept are those of keys handed out
        let next = self.st.cosigners.next;
        self.st.cosigners.hashes.retain(|i, _| *i < next);
        self.st.cosigners.pks.retain(|i, _| *i < next);
        self.add_cosigner_keys()
            .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
        Ok(Some(found))
    }

    /// `pqmultisig_import "record" ( "label" rescan startheight keysearch )`.
    async fn pqmultisig_import(&mut self, node: &dyn Node, p: &[Value]) -> Result<J, RpcError> {
        misc(
            "pqmultisig_import",
            "\"record\" ( \"label\" rescan startheight keysearch )",
            p,
            1,
            5,
        )?;
        let record = match &p[0] {
            Value::String(s) => {
                serde_json::from_str::<Value>(s)
                    .map_err(|_| invalid("pqmultisig-record-mismatch: the record is not JSON"))?;
                s.clone()
            }
            v => v.to_string(),
        };
        let label = match param(p, 1) {
            None => String::new(),
            Some(v) => v
                .as_str()
                .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Expected type string"))?
                .to_string(),
        };
        let rescan = crate::rpc::p_bool(p, 2, true)?;
        let start = crate::rpc::p_int(p, 3, 0)?;
        let keysearch = crate::rpc::p_int(p, 4, KEYSEARCH_DEFAULT)?;
        if !(0..=i64::from(MAX_KEY_SEARCH)).contains(&keysearch) {
            return Err(invalid("keysearch is 0 to 10,000"));
        }
        let policy = MultisigPolicy::from_record(self.network, &record).map_err(ms)?;
        let tip = self.tip_height();
        if start < 0 || start > i64::from(tip) {
            return Err(invalid(format!("startheight is 0 to {tip}")));
        }
        let hash = hex::encode(policy.hash());
        self.st.pqmultisig.insert(
            hash,
            MultisigRec {
                policy: hex::encode(policy.to_bytes()),
                label,
                start: start as u32,
            },
        );
        self.st
            .watch
            .entry(hex::encode(policy.script()))
            .or_default();
        let found = self.search_seats(&policy, keysearch as u32)?;
        self.after_import_from(node, rescan, start as u32).await?;
        let seats = self.seats(&policy);
        let mut r = J::obj()
            .with("address", J::Str(policy.address(self.network)))
            .with("k", J::Int(policy.k() as i64))
            .with("n", J::Int(policy.n() as i64))
            .with("mykeys", self.key_list(&policy, Some(&seats)))
            .with("searched", J::Bool(found.is_some()))
            .with("found", J::Int(found.unwrap_or(0) as i64));
        if found.is_none() {
            r = r.with(
                "warning",
                J::Str("The wallet is locked: this wallet's co-signer keys were not searched. Unlock it and import the record again".into()),
            );
        }
        Ok(r)
    }

    fn followed(&self) -> Vec<(MultisigPolicy, &MultisigRec)> {
        (self.st.pqmultisig.values())
            .filter_map(|r| {
                let b = hex::decode(&r.policy).ok()?;
                Some((MultisigPolicy::parse(&b).ok()?, r))
            })
            .collect()
    }

    /// The unspent coins of `script` the wallet follows, with their depth (0: in the mempool) and
    /// whether they are locked. Locked coins count in `pqmultisig_list`, as in ycash6.
    fn policy_coins(&self, script: &[u8]) -> Vec<(OutPoint, i64, i64, bool)> {
        (self.watch_coins.iter())
            .filter(|c| c.script == script)
            .filter_map(|c| {
                let d = self.depth_at(c.height, None);
                if d < 0 || self.immature(c.coinbase, d) || self.spent_at(&c.txid, c.vout, None) {
                    return None;
                }
                let locked = self.st.locks.contains(&format!("{}:{}", c.txid, c.vout));
                let txid = parse_txid(&c.txid)?;
                Some((OutPoint { txid, n: c.vout }, c.value, d, locked))
            })
            .collect()
    }

    /// ycash6 `ReleasePQMultisigLocks`: ends the newtx locks that were unlocked (lockunspent),
    /// whose spend expired, or whose coin is spent.
    fn release_multisig_locks(&mut self) {
        let tip = self.tip_height();
        let held: Vec<(String, u32)> = (self.st.pqmultisig_locks.iter())
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        for (op, expiry) in held {
            let freed = !self.st.locks.contains(&op);
            let (t, n) = op.split_once(':').unwrap_or((op.as_str(), "0"));
            let spent = self.spent_at(t, n.parse().unwrap_or(0), None);
            if freed || tip >= expiry || spent {
                if !freed {
                    self.st.locks.remove(&op);
                }
                self.st.pqmultisig_locks.remove(&op);
            }
        }
    }

    /// `pqmultisig_list`.
    fn pqmultisig_list(&self, p: &[Value]) -> Result<J, RpcError> {
        misc("pqmultisig_list", "", p, 0, 0)?;
        let mut out = Vec::new();
        for (policy, rec) in self.followed() {
            let coins = self.policy_coins(&policy.script());
            let balance: i64 = coins.iter().filter(|c| c.2 > 0).map(|c| c.1).sum();
            let unconfirmed: i64 = coins.iter().filter(|c| c.2 == 0).map(|c| c.1).sum();
            let seats = self.seats(&policy);
            out.push(
                J::obj()
                    .with("address", J::Str(policy.address(self.network)))
                    .with("label", J::Str(rec.label.clone()))
                    .with("k", J::Int(policy.k() as i64))
                    .with("n", J::Int(policy.n() as i64))
                    .with("keys", self.key_list(&policy, None))
                    .with("mykeys", self.key_list(&policy, Some(&seats)))
                    .with("balance", J::Amount(balance))
                    .with("unconfirmed", J::Amount(unconfirmed))
                    .with("utxocount", J::Int(coins.len() as i64))
                    .with("record", J::Raw(policy.to_record(self.network))),
            );
        }
        Ok(J::Arr(out))
    }

    /// The saved policy of an `sqk…` address (`SavedPolicy`).
    fn saved_policy(&self, address: &str) -> Result<MultisigPolicy, RpcError> {
        let h = yew_core::keys::parse_pq_multisig_address(self.network, address).map_err(|_| {
            invalid(format!(
                "pqmultisig-unknown-policy: not a Falcon multisig address of this network: {address}"
            ))
        })?;
        (self.followed().into_iter())
            .find(|(p, _)| p.hash() == h)
            .map(|(p, _)| p)
            .ok_or_else(|| {
                invalid(format!(
                    "pqmultisig-unknown-policy: this wallet has no policy record of {address} (pqmultisig_import)"
                ))
            })
    }

    /// `pqmultisig_newtx "address" [{"address":…,"amount":…},...] ( options )`
    /// (`BuildPQMultisigSpend`).
    async fn pqmultisig_newtx(
        &mut self,
        node: &dyn Node,
        c: &Chain,
        p: &[Value],
    ) -> Result<J, RpcError> {
        misc(
            "pqmultisig_newtx",
            "\"address\" [{\"address\":…,\"amount\":…},...] ( options )",
            p,
            2,
            3,
        )?;
        require_usable(c)?;
        let policy = self.saved_policy(p[0].as_str().unwrap_or_default())?;
        let script = policy.script();
        let outs = p[1]
            .as_array()
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "outputs is an array"))?;
        let mut pay: Vec<TxOut> = Vec::new();
        for o in outs {
            let o = o
                .as_object()
                .ok_or_else(|| invalid("Invalid parameter, expected object"))?;
            if let Some(k) = o.keys().find(|k| *k != "address" && *k != "amount") {
                return Err(invalid(format!("Invalid parameter, unknown key: {k}")));
            }
            let a = o.get("address").and_then(Value::as_str).unwrap_or_default();
            let s = parse_taddr_script(self.network, a)
                .or_else(|| {
                    yew_core::keys::parse_pq_multisig_address(self.network, a)
                        .ok()
                        .map(|h| yew_core::script::pq_multisig_script(&h))
                })
                .ok_or_else(|| {
                    RpcError::new(
                        code::INVALID_ADDRESS_OR_KEY,
                        format!("A multisig payment pays transparent, post-quantum and multisig addresses only: {a}"),
                    )
                })?;
            let v = o
                .get("amount")
                .and_then(amount_from_json)
                .filter(|v| *v > 0)
                .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Invalid amount"))?;
            if pay.iter().any(|x| x.script_pubkey == s) {
                return Err(invalid(format!(
                    "Invalid parameter, duplicated address: {a}"
                )));
            }
            pay.push(TxOut {
                value: v,
                script_pubkey: s,
            });
        }
        let (mut fee_opt, mut minconf, mut delta, mut subtract) =
            (None, 1i64, DEFAULT_EXPIRY_DELTA as i64, false);
        let mut named: Option<Vec<OutPoint>> = None;
        if let Some(opt) = param(p, 2) {
            let opt = opt
                .as_object()
                .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "options is an object"))?;
            for k in opt.keys() {
                if !["fee", "minconf", "expirydelta", "subtractfee", "inputs"].contains(&k.as_str())
                {
                    return Err(invalid(format!("Invalid parameter, unknown option: {k}")));
                }
            }
            let get = |k: &str| opt.get(k).filter(|v| !v.is_null());
            if let Some(f) = get("fee") {
                fee_opt = Some(
                    amount_from_json(f)
                        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Invalid amount"))?,
                );
            }
            if let Some(m) = get("minconf") {
                minconf = m
                    .as_i64()
                    .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Expected type number"))?;
                if minconf < 0 {
                    return Err(invalid("minconf is 0 or more"));
                }
            }
            if let Some(d) = get("expirydelta") {
                delta = d
                    .as_i64()
                    .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Expected type number"))?;
            }
            if let Some(s) = get("subtractfee") {
                subtract = s
                    .as_bool()
                    .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Expected type bool"))?;
            }
            if let Some(ins) = get("inputs") {
                let ins = ins
                    .as_array()
                    .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "inputs is an array"))?;
                let mut ops = Vec::new();
                for i in ins {
                    let bad =
                        || invalid("Invalid parameter, an input is {\"txid\":\"hex\",\"vout\":n}");
                    let t = i.get("txid").and_then(Value::as_str).ok_or_else(bad)?;
                    let n = i.get("vout").filter(|v| v.is_number()).ok_or_else(bad)?;
                    let txid = parse_txid(t)
                        .ok_or_else(|| invalid(format!("Invalid parameter, txid: {t}")))?;
                    let n = n.as_i64().unwrap_or(-1);
                    if n < 0 {
                        return Err(invalid("Invalid parameter, vout is 0 or more"));
                    }
                    ops.push(OutPoint { txid, n: n as u32 });
                }
                named = Some(ops);
            }
        }
        // the expiry: next + delta, at most one below the next upgrade
        let (lo, hi) = (
            *EXPIRY_DELTA_RANGE.start() as i64,
            *EXPIRY_DELTA_RANGE.end() as i64,
        );
        if delta < lo || delta > hi {
            return Err(invalid(format!(
                "pqmultisig-expirydelta-out-of-range: {delta}, the range is {lo} to {hi}"
            )));
        }
        let next = c.next.height as i64;
        let mut expiry = next + delta;
        if let Some(&u) = c.upgrades.iter().min() {
            let last = u as i64 - 1;
            if last < next + lo {
                return Err(invalid(format!("pqmultisig-branch-changed: a network upgrade activates at height {u}, too soon for the signers; build the payment after it")));
            }
            expiry = expiry.min(last);
        }
        let expiry = expiry.min(499_999_999) as u32;
        if pay.is_empty() {
            return Err(invalid("pqmultisig_newtx needs at least one output"));
        }
        let total: i64 = pay.iter().map(|o| o.value).sum();

        // the candidates
        self.release_multisig_locks();
        let mut candidates: Vec<(OutPoint, i64, bool)> = (self.policy_coins(&script).into_iter())
            .filter(|c| c.2 >= minconf)
            .map(|c| (c.0, c.1, c.3))
            .collect();
        let max_in = (yew_core::build::any_to_any::MAX_STANDARD_TX_SIGOPS
            / (yew_core::build::any_to_any::PQ_SIGOP_COST * policy.k()))
        .min(yew_core::build::any_to_any::MAX_PQ_INPUTS_PER_TX);
        let mut chosen: Vec<(OutPoint, i64)> = Vec::new();
        if let Some(ops) = &named {
            for op in ops {
                if chosen.iter().any(|c| c.0 == *op) {
                    return Err(invalid(format!(
                        "Invalid parameter, duplicated input: {}",
                        op.display()
                    )));
                }
                let c = candidates.iter().find(|c| c.0 == *op).ok_or_else(|| {
                    invalid(format!(
                        "Invalid parameter, input {}:{} is not an unspent coin of this address with {minconf} confirmations",
                        txid_hex(&op.txid),
                        op.n
                    ))
                })?;
                if c.2 {
                    return Err(invalid(format!(
                        "Invalid parameter, input {}:{} is locked (lockunspent)",
                        txid_hex(&op.txid),
                        op.n
                    )));
                }
                chosen.push((c.0, c.1));
            }
            if chosen.len() > max_in {
                return Err(invalid(format!(
                    "pqmultisig-too-many-inputs: {} inputs named; a {}-of-{} spend takes at most {max_in}",
                    chosen.len(),
                    policy.k(),
                    policy.n()
                )));
            }
        } else {
            candidates.retain(|c| !c.2);
            candidates.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then((a.0.txid, a.0.n).cmp(&(b.0.txid, b.0.n)))
            });
        }
        let (rate, cap) = crate::send::pq_fee_params(node).await;
        let mut with_change = pay.clone();
        with_change.push(TxOut {
            value: 0,
            script_pubkey: script.clone(),
        });
        let fee_for = |n: usize| -> Result<i64, RpcError> {
            let mut tx = Transaction::new_v4();
            tx.vin = (0..n)
                .map(|i| {
                    TxIn::new(OutPoint {
                        txid: [0; 32],
                        n: i as u32,
                    })
                })
                .collect();
            tx.vout = with_change.clone();
            tx.expiry_height = expiry;
            let sizes = vec![policy.script_sig_size(); n];
            let e = |e: yew_core::tx::TxError| RpcError::new(code::INTERNAL_ERROR, e.to_string());
            let bytes = tx.size_with_script_sigs(&sizes).map_err(e)?;
            let conventional = tx.zip317_conventional_fee(&sizes).map_err(e)?;
            Ok((rate * bytes as i64 / 1000).max(conventional))
        };
        let enough = |sum: i64, fee: i64| {
            if subtract {
                sum >= total
            } else {
                sum >= total + fee
            }
        };
        let (mut sum, mut fee) = (0i64, 0i64);
        if named.is_some() {
            sum = chosen.iter().map(|c| c.1).sum();
            fee = match fee_opt {
                Some(f) => f,
                None => fee_for(chosen.len())?,
            };
            if !enough(sum, fee) {
                return Err(RpcError::new(
                    code::WALLET_INSUFFICIENT_FUNDS,
                    format!(
                        "Insufficient funds: the inputs named hold {}, the payment needs {} and a fee of {}",
                        crate::rpc::format_money(sum),
                        crate::rpc::format_money(total),
                        crate::rpc::format_money(fee)
                    ),
                ));
            }
        } else {
            let mut ok = false;
            for n in 1..=max_in.min(candidates.len()) {
                chosen.push((candidates[n - 1].0, candidates[n - 1].1));
                sum += candidates[n - 1].1;
                fee = match fee_opt {
                    Some(f) => f,
                    None => fee_for(n)?,
                };
                if enough(sum, fee) {
                    ok = true;
                    break;
                }
            }
            if !ok {
                let all: i64 = candidates.iter().map(|c| c.1).sum();
                let f_max = match fee_opt {
                    Some(f) => f,
                    None => fee_for(max_in)?,
                };
                if candidates.len() > max_in && enough(all, f_max) {
                    return Err(invalid(format!(
                        "pqmultisig-too-many-inputs: a {}-of-{} spend takes at most {max_in} inputs; its {max_in} largest coins can send at most {}. Pay a part of the coins to the same address first, then pay from the result",
                        policy.k(),
                        policy.n(),
                        crate::rpc::format_money((sum - f_max).max(0))
                    )));
                }
                let f = match fee_opt {
                    Some(f) => f,
                    None => fee_for(candidates.len().max(1))?,
                };
                return Err(RpcError::new(
                    code::WALLET_INSUFFICIENT_FUNDS,
                    format!(
                        "Insufficient funds: the address holds {} in {} coins with {minconf} confirmations, the payment needs {} and a fee of {}",
                        crate::rpc::format_money(all),
                        candidates.len(),
                        crate::rpc::format_money(total),
                        crate::rpc::format_money(f)
                    ),
                ));
            }
        }
        if let Some(f) = fee_opt {
            let least = fee_for(chosen.len())?;
            if f < least {
                return Err(invalid(format!(
                    "Fee {} is below the {} this spend needs",
                    crate::rpc::format_money(f),
                    crate::rpc::format_money(least)
                )));
            }
            if f > cap {
                return Err(invalid(format!(
                    "Fee {} is above the {} a post-quantum spend may pay",
                    crate::rpc::format_money(f),
                    crate::rpc::format_money(cap)
                )));
            }
        }
        let dust = |o: &TxOut| o.value < crate::send::dust_threshold(&o.script_pubkey);
        let mut outs = pay;
        let mut change = sum - total - if subtract { 0 } else { fee };
        if subtract {
            let part = fee / outs.len() as i64;
            let rest = fee - part * outs.len() as i64;
            for (j, o) in outs.iter_mut().enumerate() {
                o.value -= part + if j == 0 { rest } else { 0 };
                if o.value <= 0 || dust(o) {
                    return Err(invalid(format!(
                        "Output {j} is dust after its part of the fee"
                    )));
                }
            }
        }
        if let Some(j) = outs.iter().position(dust) {
            return Err(invalid(format!("Invalid amount: output {j} is dust")));
        }
        if change > 0 {
            let o = TxOut {
                value: change,
                script_pubkey: script.clone(),
            };
            if dust(&o) {
                fee += change;
                change = 0;
            } else {
                outs.push(o);
            }
        }
        // the container
        let mut tx = Transaction::new_v4();
        tx.vin = chosen.iter().map(|c| TxIn::new(c.0)).collect();
        tx.vout = outs;
        tx.expiry_height = expiry;
        let txb = tx
            .serialize()
            .map_err(|e| RpcError::new(code::INTERNAL_ERROR, e.to_string()))?;
        let mut b = MAGIC.to_vec();
        b.extend([VERSION, network_byte(self.network)]);
        b.extend(c.next.branch_id.to_le_bytes());
        for part in [txb, policy.to_bytes()] {
            compact(&mut b, part.len());
            b.extend(part);
        }
        b.extend(chosen.iter().flat_map(|c| c.1.to_le_bytes()));
        b.push(0);
        let sum256 = sha2::Sha256::digest(&b);
        b.extend_from_slice(&sum256);
        let d = MultisigDraft::parse(self.network, &b).map_err(ms)?;
        let inputs = (chosen.iter())
            .map(|(op, a)| {
                J::obj()
                    .with("txid", J::Str(txid_hex(&op.txid)))
                    .with("vout", J::Int(op.n.into()))
                    .with("amount", J::Amount(*a))
            })
            .collect();
        // lock the coins until the payment is sent, expires or is given up (MS 4.3)
        for (op, _) in &chosen {
            let key = format!("{}:{}", txid_hex(&op.txid), op.n);
            self.st.locks.insert(key.clone());
            self.st.pqmultisig_locks.insert(key, expiry);
        }
        self.persist_state()?;
        Ok(J::obj()
            .with("container", J::Str(d.to_text()))
            .with("fee", J::Amount(fee))
            .with("inputs", J::Arr(inputs))
            .with("change", J::Amount(change))
            .with("expiryheight", J::Int(expiry.into()))
            .with("need", J::Int(policy.k() as i64))
            .with("have", J::Int(0)))
    }

    /// The raw transaction `txid` from the wallet, else from the node.
    async fn raw_tx(&self, node: &dyn Node, txid: &[u8; 32]) -> Option<String> {
        let id = txid_hex(txid);
        if let Some(w) = self.st.wtx.get(&id) {
            return Some(w.hex.clone());
        }
        node::call(node, "getrawtransaction", serde_json::json!([id]))
            .await
            .ok()
            .and_then(|v| v.as_str().map(String::from))
    }

    /// `pqmultisig_sign "container"`: the signer checks and signs (`yewd_signer::multisig`).
    async fn pqmultisig_sign(
        &mut self,
        node: &dyn Node,
        c: &Chain,
        p: &[Value],
    ) -> Result<J, RpcError> {
        misc("pqmultisig_sign", "\"container\"", p, 1, 1)?;
        let d = read(self.network, &p[0])?;
        require_usable(c)?;
        let v = d.view();
        check_branch_and_expiry(&v, &c.next)?;
        if check_amounts(node, &v).await? != "checked" {
            return Err(invalid("pqmultisig-amounts-unknown: this node did not find every coin of the container, so it cannot check the amounts; it does not sign"));
        }
        let mut parents: BTreeMap<[u8; 32], String> = BTreeMap::new();
        for (op, _) in &v.inputs {
            if let std::collections::btree_map::Entry::Vacant(e) = parents.entry(op.txid) {
                if let Some(h) = self.raw_tx(node, &op.txid).await {
                    e.insert(h);
                }
            }
        }
        let keys: Vec<u32> = (0..v.policy.n().min(MAX_KEYS))
            .filter_map(|i| self.cosigner_index(&place_hash(&v.policy, i)))
            .collect();
        let req = MultisigSignRequest {
            container: d.to_text(),
            parents: parents.into_values().collect(),
            next_height: c.next.height,
            branch_id: c.next.branch_id,
            multisig: c.next.multisig,
            keys,
            preview: v.lines(self.network, true),
        };
        let (container, added) = match self.signer.request(Request::SignMultisig(req)) {
            Ok(Response::MultisigSigned(s)) => (s.container, s.added),
            Ok(Response::Refused(r))
                if r.code == refuse::FAILED && r.reason.starts_with("pqmultisig-") =>
            {
                return Err(invalid(r.reason))
            }
            other => return Err(signer_error(other)),
        };
        let signed = MultisigDraft::from_text(self.network, &container).map_err(ms)?;
        if signed.id() != d.id() {
            return Err(RpcError::new(
                code::INTERNAL_ERROR,
                "yewd: the signer signed another payment",
            ));
        }
        let sv = signed.view();
        let text = if added > 0 {
            container
        } else {
            p[0].as_str().unwrap_or_default().to_string()
        };
        Ok(J::obj()
            .with("container", J::Str(text))
            .with("added", J::Int(added.into()))
            .with("have", J::Int(have(&sv) as i64))
            .with("need", J::Int(sv.policy.k() as i64))
            .with("complete", J::Bool(sv.complete())))
    }
}
