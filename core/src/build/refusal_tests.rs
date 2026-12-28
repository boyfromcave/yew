//! What a refusal leaves of a payment from the private balance: the carrier funding of a mint and
//! the private send.
use super::*;
use crate::build::mint_sapling::carrier_step_sapling;
use crate::build::pq_send::SaplingSide;
use crate::gate::Validator;
use crate::net::{rpc, CompactClient, YellowbackClient};
use crate::params::{self, VAULT_BRANCH_ID};
use std::sync::{Arc, Mutex};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn params_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("YEW_SAPLING_PARAMS") {
        return d.into();
    }
    let home = std::env::var("HOME").unwrap_or_default();
    format!("{home}/Library/Application Support/ZcashParams").into()
}

/// (dry run: verdict or status, send: error code or status)
type Answers = Arc<Mutex<(Result<&'static str, u32>, Result<i32, u32>)>>;

async fn server(answers: Answers) -> tonic::transport::Channel {
    use prost::Message;
    use tonic::codegen::http;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let given = answers.clone();
            tokio::spawn(async move {
                let mut c = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut out))) = c.accept().await {
                    let path = req.uri().path().to_string();
                    let head = http::Response::builder()
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut s = out.send_response(head, false).unwrap();
                    let (dry, send) = *given.lock().unwrap();
                    let answer: Result<Vec<u8>, u32> = if path.ends_with("ValidateRawTransaction") {
                        dry.map(|verdict| {
                            rpc::YedValidation {
                                valid: true,
                                verdict: verdict.into(),
                                block_valid: true,
                                mempool_expiry_ok: true,
                                ..Default::default()
                            }
                            .encode_to_vec()
                        })
                    } else if path.ends_with("SendTransaction") {
                        send.map(|code| {
                            rpc::SendResponse {
                                error_code: code,
                                error_message: if code == 0 {
                                    String::new()
                                } else {
                                    "refused-by-node".into()
                                },
                            }
                            .encode_to_vec()
                        })
                    } else if path.ends_with("GetLightdInfo") {
                        match INFO.lock().unwrap().clone() {
                            Some((chain_name, branch)) => Ok(rpc::LightdInfo {
                                taddr_support: true,
                                chain_name,
                                consensus_branch_id: format!("{branch:08x}"),
                                block_height: 120,
                                ..Default::default()
                            }
                            .encode_to_vec()),
                            None => Err(12),
                        }
                    } else {
                        Err(12)
                    };
                    let mut code = 0;
                    match answer {
                        Ok(m) => {
                            let mut f = vec![0u8];
                            f.extend_from_slice(&(m.len() as u32).to_be_bytes());
                            f.extend_from_slice(&m);
                            s.send_data(f.into(), false).unwrap();
                        }
                        Err(e) => code = e,
                    }
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", code.to_string().parse().unwrap());
                    s.send_trailers(trailers).unwrap();
                }
            });
        }
    });
    tonic::transport::Endpoint::from_shared(url)
        .unwrap()
        .connect_lazy()
}

fn estimate(ref_height: u32, owner: [u8; 20]) -> MintEstimate {
    MintEstimate {
        cents: 10_000,
        lock_blocks: 48,
        term_class: "A".into(),
        ref_height,
        lock_height: ref_height + 48,
        claim_height: ref_height + 72,
        required_zat: 20_000_000,
        collateral_zat: 20_000_000,
        fee_zat: 0,
        protocol_fee_cents: 0,
        network_fee_zat: 2_000,
        attest_fee_zat: 0,
        payee: String::new(),
        owner_hash160: owner,
        p_mint: 520_000,
        armed: true,
        bundle_seqs: vec![],
        total_zat: 0,
        available_zat: 0,
        fee_guard: Default::default(),
        source: MintSource::Sapling,
        carrier_fee_zat: 1_000,
        carrier_fee_guard: None,
    }
}

/// One case: returns (result, spendable private zat, pending txs, mint rows, spendable public coins).
fn case(
    name: &str,
    dry: Result<&'static str, u32>,
    send: Result<i32, u32>,
    dead: bool,
) -> (Result<i64, String>, u64, usize, usize, usize, u64) {
    let dir = std::env::temp_dir().join(format!("yew-refusal-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("w.sqlite");
    let open = || {
        Wallet::open(
            path.to_str().unwrap(),
            params::Network::Regtest,
            PHRASE,
            "",
            Some(100),
        )
        .unwrap()
    };
    let mut w = open();
    w.set_vault_activation(Some(1)).unwrap();
    let raw0 = w
        .shielded_mut()
        .unwrap()
        .receive_for_test(100, 120, &[30_000_000], &params_dir());
    let fetched: std::collections::HashMap<[u8; 32], Vec<u8>> =
        [(Transaction::parse(&raw0).unwrap().1, raw0.clone())]
            .into_iter()
            .collect();
    let flat = w.pq_terms().flat_zat;
    let side = SaplingSide::of(&w, &params_dir()).unwrap();
    let owner_row = fresh_external(&w).unwrap();
    let owner = crate::pq::PqKeyId {
        scheme: crate::pq::SCHEME_SLH_DSA_SHA2_128S,
        hash: [0x5a; 32],
    };
    let p = Prepared {
        est: estimate(118, owner_row.hash160),
        carrier_quote: 0,
        bundle_bytes: vec![0xb7; 40],
        seqs: vec![],
        owner_row,
        owner,
        fee_zat: 0,
        payee: String::new(),
        attest_payee_addr: String::new(),
        attest_fee_zat: 0,
    };
    let staged = p.staged(&w);
    let picked = w
        .shielded_mut()
        .unwrap()
        .select_spends((CARRIER_VALUE + staged) as u64, |n| {
            sapling_carrier_fee(flat, n) as u64
        })
        .unwrap();
    let p = Prepared {
        carrier_quote: picked.fee_zat as i64,
        ..p
    };
    let before = w.shielded().unwrap().balance().unwrap().spendable_zat;
    assert_eq!(before, 30_000_000);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(async {
        let ch = if dead {
            tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy()
        } else {
            server(Arc::new(Mutex::new((dry, send)))).await
        };
        let mut c = CompactClient::from_channel(ch.clone());
        let mut v = Validator::Remote(YellowbackClient::from_channel(ch));
        carrier_step_sapling(
            &mut w,
            &mut c,
            &mut v,
            &p,
            (10_000, 48, 120, VAULT_BRANCH_ID),
            staged,
            (&picked, &fetched, &side),
        )
        .await
    });
    let r = r.map_err(|e| e.to_string());
    let state = |w: &Wallet| {
        (
            w.shielded().unwrap().balance().unwrap().spendable_zat,
            w.store.pending_txs().unwrap().len(),
            w.store.mints().unwrap().len(),
            w.spendable_utxos().unwrap().len(),
        )
    };
    let (free, pending, mints, coins) = state(&w);
    // restart: the held state is the same
    drop(w);
    let mut w = open();
    w.shielded_mut().unwrap();
    let again = state(&w);
    assert_eq!(
        again,
        (free, pending, mints, coins),
        "{name}: after a restart"
    );
    let free2 = again.0;
    drop(w);
    let _ = std::fs::remove_dir_all(&dir);
    (r, free, pending, mints, coins, free2)
}

/// Private carrier funding: whatever a server answers, the notes are held, with one pending record
/// and one mint row, over a restart too.
#[test]
fn a_refused_private_carrier_funding_is_held() {
    for (name, dry, send) in [
        ("dry-status", Err(3), Ok(0)),
        ("dry-verdict", Ok("change-floor"), Ok(0)),
        ("send-rejected", Ok("ok"), Ok(-26)),
        ("send-timeout", Ok("ok"), Err(4)),
        ("send-exhausted", Ok("ok"), Err(8)),
    ] {
        let (r, free, pending, mints, coins, _) = case(name, dry, send, false);
        let e = r.unwrap_err();
        assert!(
            e.contains("status unknown") && e.contains("after block 158"),
            "{name}: {e}"
        );
        assert!(e.contains("A server may have this payment"), "{name}: {e}");
        assert_eq!((free, pending, mints, coins), (0, 1, 1, 0), "{name}: held");
    }
    // accepted
    let (r, free, pending, mints, coins, _) = case("ok", Ok("ok"), Ok(0), false);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!((free, pending, mints, coins), (0, 1, 1, 0), "sent");
}

/// No server at all (a closed port): a call that fails on a channel is not known to have stayed on
/// the device. It is held like a refusal, and the text does not say that a server has it.
#[test]
fn private_carrier_funding_without_a_server() {
    let (r, free, pending, mints, _, _) = case("dead", Ok("ok"), Ok(0), true);
    let e = r.unwrap_err();
    assert_eq!((free, pending, mints), (0, 1, 1), "{e}");
    assert!(e.contains("A server may have this payment"), "{e}");
    assert!(!e.contains("The server has"), "{e}");
}

static INFO: Mutex<Option<(String, u32)>> = Mutex::new(None);

/// A private send (private to public) that a server refuses: its notes stay held, over a restart
/// too.
#[test]
fn a_refused_private_send_is_held() {
    use crate::build::yec_private::{confirm_yec_send, Funding, YecSendPlan};
    for (name, send, held) in [
        ("p-rejected", Ok(-26), true),
        ("p-timeout", Err(4), true),
        ("p-ok", Ok(0), true),
    ] {
        let dir = std::env::temp_dir().join(format!("yew-refusal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.sqlite");
        let open = || {
            Wallet::open(
                path.to_str().unwrap(),
                params::Network::Regtest,
                PHRASE,
                "",
                Some(100),
            )
            .unwrap()
        };
        let mut w = open();
        w.shielded_mut()
            .unwrap()
            .receive_for_test(100, 120, &[30_000_000], &params_dir());
        let ours = match w.shielded().unwrap().check_branch_at(120, 0, false, None) {
            Err(crate::shielded::ShieldedError::Branch { ours, .. }) => ours,
            r => panic!("{r:?}"),
        };
        *INFO.lock().unwrap() = Some((params::Network::Regtest.chain_name().to_string(), ours));
        let to = crate::keys::encode_p2pkh(params::Network::Regtest, &[0x4e; 20]);
        let plan = w.shielded_mut().unwrap().plan(&to, 300_000, None).unwrap();
        let plan = YecSendPlan {
            funding: Funding::Shielded(Box::new(plan)),
            reveals_shielded: true,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let r = rt.block_on(async {
            let ch = server(Arc::new(Mutex::new((Ok("ok"), send)))).await;
            let mut c = CompactClient::from_channel(ch);
            confirm_yec_send(&mut w, &mut c, &mut Validator::Absent, &plan, &params_dir()).await
        });
        let r = r.map(|c| c.txid).map_err(|e| e.to_string());
        let free = w.shielded().unwrap().balance().unwrap().spendable_zat;
        drop(w);
        let mut w = open();
        w.shielded_mut().unwrap();
        let again = w.shielded().unwrap().balance().unwrap().spendable_zat;
        drop(w);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(r.is_err(), name != "p-ok", "{name}");
        if let Err(e) = &r {
            assert!(
                e.contains("status unknown") && e.contains("after block"),
                "{name}: {e}"
            );
        }
        assert_eq!(
            (free == 0, again == 0),
            (held, held),
            "{name}: free {free}, after a restart {again}"
        );
    }
}
