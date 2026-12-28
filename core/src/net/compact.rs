// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The typed T0 client over `CompactTxStreamer` (plan §1.4, §3.2; yodl 0.4.6 baseline):
//! `GetLightdInfo`, `GetLatestBlock`, `GetAddressUtxos`, `GetTaddressTxids` (a stream of raw
//! transactions with heights), `GetTaddressBalance`, `SendTransaction`.
//!
//! Nothing here interprets bytes: raw transactions go to [`crate::tx::Transaction::parse`],
//! scripts to [`crate::coins`].

use super::rpc;
use super::{limits, Channel, CompactTxStreamerClient, NetError, Server};
use crate::params::Network;

/// What `GetLightdInfo` told us, reduced to what the wallet keeps (plan §3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightdInfo {
    /// `chainName` as reported.
    pub chain_name: String,
    /// The network it maps to, if known.
    pub network: Option<Network>,
    /// `consensusBranchId`, parsed from the hex string the server sends.
    pub branch_id: u32,
    /// `blockHeight`.
    pub block_height: u64,
    /// `saplingActivationHeight`.
    pub sapling_activation_height: u64,
    /// `taddrSupport` (must be true).
    pub taddr_support: bool,
    /// `version`, `vendor` (display only).
    pub version: String,
    /// `zcashdBuild` (display only).
    pub zcashd_build: String,
}

/// One entry of `GetAddressUtxos`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    /// The address the server matched.
    pub address: String,
    /// The txid in internal byte order.
    pub txid: [u8; 32],
    /// The output index.
    pub index: u32,
    /// The scriptPubKey.
    pub script: Vec<u8>,
    /// The value in zatoshi.
    pub value_zat: i64,
    /// The height it was mined at.
    pub height: u64,
    /// The output belongs to a coinbase transaction (`GetAddressUtxosReply.coinbase`,
    /// lightwalletd-dd beta4). A server without the field always says false: the sync then
    /// checks the creating transaction itself (`sync::mark_coinbase`).
    pub coinbase: bool,
}

/// A raw transaction with the height it was mined at (`RawTransaction`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawTx {
    /// The serialized transaction.
    pub data: Vec<u8>,
    /// The height (`u64::MAX` when the server reports −1, i.e. mempool).
    pub height: u64,
}

/// The connected client.
#[derive(Clone, Debug)]
pub struct CompactClient {
    inner: CompactTxStreamerClient<Channel>,
    /// The channel itself: the light library's shielded sync runs over it too (Z-3), so every
    /// lightwalletd call uses YEW's TLS settings and certificate pin.
    channel: Channel,
}

/// The metadata key (a trailer) of an address answer that says how far the server had read the
/// chain when it answered. Servers before beta7 do not send it.
pub const INDEX_HEIGHT_KEY: &str = "address-index-height";

/// The height in one set of answer metadata; `None` when it is absent or not a number.
fn index_height(m: &tonic::metadata::MetadataMap) -> Option<u64> {
    m.get(INDEX_HEIGHT_KEY)?.to_str().ok()?.parse().ok()
}

/// Transaction bytes of a history answer handed on at a time, so a long one is never held whole.
const TX_CHUNK: usize = 2 << 20;

/// Page size for `GetAddressUtxos` (`maxEntries`; 0 means unlimited on the server, but a page
/// keeps memory bounded on a phone).
const UTXO_PAGE: u32 = 1000;

impl CompactClient {
    /// Connect to `server`.
    pub async fn connect(server: &Server) -> Result<CompactClient, NetError> {
        let channel = server.connect().await?;
        Ok(CompactClient::from_channel(channel))
    }

    /// Wrap an existing channel (tests, or sharing with the Yellowback client).
    pub fn from_channel(channel: Channel) -> CompactClient {
        CompactClient {
            inner: CompactTxStreamerClient::new(channel.clone()),
            channel,
        }
    }

    /// The channel this client runs over (YEW's TLS, roots and pin).
    pub fn channel(&self) -> Channel {
        self.channel.clone()
    }

    /// `GetLightdInfo`.
    pub async fn lightd_info(&mut self) -> Result<LightdInfo, NetError> {
        let i = self
            .inner
            .get_lightd_info(rpc::Empty {})
            .await?
            .into_inner();
        let branch_id = u32::from_str_radix(i.consensus_branch_id.trim_start_matches("0x"), 16)
            .map_err(|_| {
                NetError::Mismatch(format!("bad consensusBranchId {:?}", i.consensus_branch_id))
            })?;
        Ok(LightdInfo {
            network: Network::from_name(&i.chain_name),
            chain_name: i.chain_name,
            branch_id,
            block_height: i.block_height,
            sapling_activation_height: i.sapling_activation_height,
            taddr_support: i.taddr_support,
            version: format!("{} {}", i.vendor, i.version),
            zcashd_build: i.zcashd_build,
        })
    }

    /// `GetLightdInfo`, then check it is a server for `network` with transparent support
    /// (plan §3.5) and a `consensusBranchId` of that network ([`Network::branch_ids`], audit
    /// G-5): a branch id of another chain or epoch is refused before anything is signed.
    pub async fn lightd_info_for(&mut self, network: Network) -> Result<LightdInfo, NetError> {
        let info = self.lightd_info().await?;
        check_lightd_info(&info, network)?;
        Ok(info)
    }

    /// `GetLatestBlock`: the tip height.
    pub async fn latest_height(&mut self) -> Result<u64, NetError> {
        Ok(self
            .inner
            .get_latest_block(rpc::ChainSpec {})
            .await?
            .into_inner()
            .height)
    }

    /// `GetBlock(height)`: the block hash in internal (wire) byte order — what the node's
    /// `uint256::begin()` gives and what `AttestMessage` hashes (`attest.h:19-22`);
    /// lightwalletd's `CompactBlock.hash` is `GetEncodableHash`, little-endian wire order
    /// (`lightwalletd-dd/parser/block.go:52-55`).
    pub async fn block_hash(&mut self, height: u64) -> Result<[u8; 32], NetError> {
        let b = self
            .inner
            .get_block(rpc::BlockId {
                height,
                hash: Vec::new(),
            })
            .await?
            .into_inner();
        let mut h = [0u8; 32];
        if b.hash.len() != 32 {
            return Err(NetError::Mismatch(format!(
                "block {height}: hash of {} bytes",
                b.hash.len()
            )));
        }
        h.copy_from_slice(&b.hash);
        Ok(h)
    }

    /// `GetAddressUtxos` for `addresses` from `start_height`, paged by `maxEntries`. The proto
    /// has no cursor, so paging re-asks with a larger `maxEntries` until the reply is shorter
    /// than the page; the last page is the whole set. More than [`limits::MAX_UTXOS`] entries
    /// is refused (audit G-7); a malformed entry is refused (audit G-8).
    pub async fn address_utxos(
        &mut self,
        addresses: &[String],
        start_height: u64,
    ) -> Result<Vec<Utxo>, NetError> {
        Ok(self.address_utxos_read(addresses, start_height).await?.0)
    }

    /// [`CompactClient::address_utxos`], with the height the server had read the chain to
    /// ([`INDEX_HEIGHT_KEY`]; `None` when it does not say).
    pub async fn address_utxos_read(
        &mut self,
        addresses: &[String],
        start_height: u64,
    ) -> Result<(Vec<Utxo>, Option<u64>), NetError> {
        let mut max_entries = UTXO_PAGE;
        loop {
            let reply = self
                .inner
                .get_address_utxos(rpc::GetAddressUtxosArg {
                    addresses: addresses.to_vec(),
                    start_height,
                    max_entries,
                })
                .await?;
            let read = index_height(reply.metadata());
            let reply = reply.into_inner();
            let n = reply.address_utxos.len();
            if n > limits::MAX_UTXOS {
                return Err(NetError::TooLarge {
                    what: "UTXOs",
                    limit: limits::MAX_UTXOS,
                });
            }
            if n < max_entries as usize {
                let list: Result<Vec<Utxo>, NetError> =
                    reply.address_utxos.into_iter().map(from_reply).collect();
                return Ok((list?, read));
            }
            if max_entries as usize >= limits::MAX_UTXOS {
                return Err(NetError::TooLarge {
                    what: "UTXOs",
                    limit: limits::MAX_UTXOS,
                });
            }
            max_entries = max_entries.saturating_mul(4);
        }
    }

    /// `GetTaddressTxids` for one address over `[start, end]`: every transaction touching it,
    /// as raw bytes with heights (the yodl baseline streams the transactions themselves).
    pub async fn taddress_txs(
        &mut self,
        address: &str,
        start: u64,
        end: u64,
    ) -> Result<Vec<RawTx>, NetError> {
        Ok(self.taddress_txs_read(address, start, end).await?.0)
    }

    /// [`CompactClient::taddress_txs`], with the height the server had read the chain to
    /// ([`INDEX_HEIGHT_KEY`]; `None` when it does not say).
    pub async fn taddress_txs_read(
        &mut self,
        address: &str,
        start: u64,
        end: u64,
    ) -> Result<(Vec<RawTx>, Option<u64>), NetError> {
        let mut out = Vec::new();
        let read = self
            .taddress_txs_each(address, start, end, |mut txs| {
                out.append(&mut txs);
                Ok::<(), NetError>(())
            })
            .await?;
        Ok((out, read))
    }

    /// [`CompactClient::taddress_txs_read`], in chunks of about [`TX_CHUNK`] bytes as they arrive.
    /// Chunks taken before an error are part of an answer that is not complete.
    pub async fn taddress_txs_each<E: From<NetError>>(
        &mut self,
        address: &str,
        start: u64,
        end: u64,
        mut take: impl FnMut(Vec<RawTx>) -> Result<(), E>,
    ) -> Result<Option<u64>, E> {
        let filter = rpc::TransparentAddressBlockFilter {
            address: address.to_string(),
            range: Some(rpc::BlockRange {
                start: Some(rpc::BlockId {
                    height: start,
                    hash: Vec::new(),
                }),
                end: Some(rpc::BlockId {
                    height: end,
                    hash: Vec::new(),
                }),
            }),
        };
        let reply = self
            .inner
            .get_taddress_txids(filter)
            .await
            .map_err(NetError::from)?;
        // An answer without a message may carry its trailers in the headers ("trailers-only").
        let in_headers = index_height(reply.metadata());
        let mut stream = reply.into_inner();
        let mut chunk = Vec::new();
        let (mut count, mut bytes, mut held) = (0usize, 0usize, 0usize);
        while let Some(t) = stream.message().await.map_err(NetError::from)? {
            // Bounded per call (audit G-7): the server, not the chain, decides what it streams.
            bytes = bytes.saturating_add(t.data.len());
            count += 1;
            if count > limits::MAX_TXS_PER_ADDRESS {
                return Err(NetError::TooLarge {
                    what: "transactions for one address",
                    limit: limits::MAX_TXS_PER_ADDRESS,
                }
                .into());
            }
            if bytes > limits::MAX_TX_BYTES_PER_ADDRESS {
                return Err(NetError::TooLarge {
                    what: "transaction bytes for one address",
                    limit: limits::MAX_TX_BYTES_PER_ADDRESS,
                }
                .into());
            }
            held += t.data.len();
            chunk.push(RawTx {
                data: t.data,
                height: t.height,
            });
            if held >= TX_CHUNK {
                take(std::mem::take(&mut chunk))?;
                held = 0;
            }
        }
        if !chunk.is_empty() {
            take(chunk)?;
        }
        let trailers = stream.trailers().await.map_err(NetError::from)?;
        Ok(trailers.as_ref().and_then(index_height).or(in_headers))
    }

    /// `GetTaddressBalance`: the server's `sum(nValue)` over the addresses — display and
    /// cross-check only, never the wallet's balance (plan §3.7: balances come from classes).
    pub async fn taddress_balance(&mut self, addresses: &[String]) -> Result<i64, NetError> {
        let b = self
            .inner
            .get_taddress_balance(rpc::AddressList {
                addresses: addresses.to_vec(),
            })
            .await?
            .into_inner();
        Ok(b.value_zat)
    }

    /// `GetTransaction(txid)` (txid in internal byte order, as lightwalletd expects it): the raw
    /// transaction and its height (0 while in the mempool). `Ok(None)` when the node does not
    /// know the txid. Used for shielded memo enhancement and transaction status
    /// (`shielded.rs`); a reply larger than [`limits::MAX_TX_BYTES_PER_ADDRESS`] is refused.
    pub async fn get_transaction(
        &mut self,
        txid: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, u64)>, NetError> {
        // lightwalletd reports 0 for a mempool transaction, and -1 (u64::MAX on the wire) for one
        // whose block is not on the best chain.
        let r = self.fetch_transaction(txid).await?;
        Ok(r.map(|(raw, h)| (raw, if h == u64::MAX { 0 } else { h })))
    }

    /// Where the server has `txid`, a transaction whose last block it has passed: its block, 0 for
    /// its mempool, `None` if nowhere. One that is only in a replaced block is nowhere: the node
    /// keeps answering it from its index, and it can not be mined any more.
    pub async fn place_of(&mut self, txid: &[u8; 32]) -> Result<Option<u64>, NetError> {
        let r = self.fetch_transaction(txid).await?;
        Ok(r.map(|(_, h)| h).filter(|h| *h != u64::MAX))
    }

    /// `GetTransaction`, with the height as it is on the wire.
    async fn fetch_transaction(
        &mut self,
        txid: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, u64)>, NetError> {
        let r = self
            .inner
            .get_transaction(rpc::TxFilter {
                block: None,
                index: 0,
                hash: txid.to_vec(),
            })
            .await;
        match r {
            Ok(resp) => {
                let t = resp.into_inner();
                if t.data.is_empty() {
                    return Ok(None);
                }
                if t.data.len() > crate::net::limits::MAX_TX_BYTES_PER_ADDRESS {
                    return Err(NetError::TooLarge {
                        what: "transaction bytes",
                        limit: crate::net::limits::MAX_TX_BYTES_PER_ADDRESS,
                    });
                }
                Ok(Some((t.data, t.height)))
            }
            Err(s) if not_found(&s) => Ok(None),
            Err(s) => Err(s.into()),
        }
    }

    /// `SendTransaction`: broadcast `raw`. Returns the node's reply text (the txid on success).
    pub async fn send_transaction(&mut self, raw: Vec<u8>) -> Result<String, NetError> {
        let r = self
            .inner
            .send_transaction(rpc::RawTransaction {
                data: raw,
                height: 0,
            })
            .await?
            .into_inner();
        if r.error_code != 0 {
            return Err(NetError::SendRejected {
                code: r.error_code,
                message: r.error_message,
            });
        }
        // lightwalletd relays zcashd's JSON reply, so the txid arrives quoted.
        Ok(r.error_message.trim().trim_matches('"').to_string())
    }
}

/// Whether a `GetTransaction` status says the node does not have the transaction: gRPC
/// `NotFound`, or the node's RPC error code -5 as the 0.4.6 lineage relays it, an `Unknown`
/// status whose message is `<code>: <text>`. The text itself decides nothing.
fn not_found(s: &tonic::Status) -> bool {
    let node_code = || s.message().split_once(": ")?.0.parse::<i32>().ok();
    match s.code() {
        tonic::Code::NotFound => true,
        tonic::Code::Unknown => node_code() == Some(-5),
        _ => false,
    }
}

/// The `chainName` / `taddrSupport` / `consensusBranchId` checks of [`CompactClient::lightd_info_for`].
fn check_lightd_info(info: &LightdInfo, network: Network) -> Result<(), NetError> {
    if info.network != Some(network) {
        return Err(NetError::Mismatch(format!(
            "server chain is {:?}, wallet is {}",
            info.chain_name,
            network.chain_name()
        )));
    }
    if !info.taddr_support {
        return Err(NetError::Mismatch("server has no taddrSupport".into()));
    }
    if !network.branch_ids().contains(&info.branch_id) {
        return Err(NetError::Mismatch(format!(
            "server reports consensusBranchId {:08x}, which is not a Ycash {} epoch",
            info.branch_id,
            network.chain_name()
        )));
    }
    Ok(())
}

/// One `GetAddressUtxos` entry, refused when malformed (audit G-8): a txid that is not 32
/// bytes or a negative index would otherwise become a phantom coin `0000…:n`.
fn from_reply(r: rpc::GetAddressUtxosReply) -> Result<Utxo, NetError> {
    let txid: [u8; 32] = r.txid.as_slice().try_into().map_err(|_| {
        NetError::Mismatch(format!(
            "GetAddressUtxos entry with a {}-byte txid",
            r.txid.len()
        ))
    })?;
    if r.index < 0 {
        return Err(NetError::Mismatch(format!(
            "GetAddressUtxos entry with index {}",
            r.index
        )));
    }
    Ok(Utxo {
        address: r.address,
        txid,
        index: r.index as u32,
        script: r.script,
        value_zat: r.value_zat,
        height: r.height,
        coinbase: r.coinbase,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hostile_entry(txid: Vec<u8>, index: i32) -> rpc::GetAddressUtxosReply {
        rpc::GetAddressUtxosReply {
            address: "s1x".into(),
            txid,
            index,
            script: vec![0x76, 0xa9, 0x14],
            value_zat: 10_000,
            height: 5,
            coinbase: false,
        }
    }

    /// Only a status code says that the node does not have a transaction.
    #[test]
    fn not_found_is_a_code() {
        use tonic::{Code, Status};
        let text = "-5: No such mempool or blockchain transaction. Use gettransaction for wallet transactions.";
        assert!(not_found(&Status::new(Code::NotFound, "")));
        assert!(not_found(&Status::new(Code::Unknown, text)));
        for (code, message) in [
            (Code::Unavailable, text),
            (Code::Internal, text),
            (Code::DeadlineExceeded, text),
            (
                Code::Unknown,
                "dial tcp: lookup ycashd-5.ycash.svc: no such host",
            ),
            (Code::Unknown, "No such mempool or blockchain transaction"),
            (Code::Unknown, "error -5: no"),
            (Code::Unknown, "-50: no"),
            (Code::Unknown, "-500: no"),
            (Code::Unknown, " -5: no"),
            (Code::Unknown, "-5 no"),
            (Code::Unknown, "5: no"),
            (Code::Unknown, ""),
        ] {
            assert!(
                !not_found(&Status::new(code, message)),
                "{code:?} {message}"
            );
        }
    }

    /// A hostile server's malformed UTXO entry is refused, never zero-filled (audit G-8).
    #[test]
    fn malformed_utxo_entries_are_refused() {
        assert!(from_reply(hostile_entry(vec![1; 31], 0)).is_err());
        assert!(from_reply(hostile_entry(vec![1; 33], 0)).is_err());
        assert!(from_reply(hostile_entry(Vec::new(), 0)).is_err());
        assert!(from_reply(hostile_entry(vec![1; 32], -1)).is_err());
        let ok = from_reply(hostile_entry(vec![7; 32], 3)).unwrap();
        assert_eq!((ok.txid, ok.index), ([7; 32], 3));
    }

    /// A hostile server's `GetLightdInfo` naming another chain's branch id is refused before
    /// anything is signed (audit G-5).
    #[test]
    fn foreign_branch_ids_are_refused() {
        let info = |branch_id: u32, chain: &str, taddr: bool| LightdInfo {
            chain_name: chain.into(),
            network: Network::from_name(chain),
            branch_id,
            block_height: 1,
            sapling_activation_height: 1,
            taddr_support: taddr,
            version: String::new(),
            zcashd_build: String::new(),
        };
        assert!(check_lightd_info(&info(0x19bd_2d2f, "regtest", true), Network::Regtest).is_ok());
        assert!(check_lightd_info(&info(0x374d_694f, "main", true), Network::Mainnet).is_ok());
        // Zcash's current epochs and the shared pre-fork epochs.
        for foreign in [
            0x76b8_09bb,
            0x5ba8_1b19,
            0xc2d6_d0b4,
            0xc8e7_1055,
            0,
            0xffff_ffff,
        ] {
            assert!(
                check_lightd_info(&info(foreign, "main", true), Network::Mainnet).is_err(),
                "{foreign:08x}"
            );
        }
        assert!(check_lightd_info(&info(0x19bd_2d2f, "test", true), Network::Mainnet).is_err());
        assert!(check_lightd_info(&info(0x19bd_2d2f, "main", false), Network::Mainnet).is_err());
    }
}
