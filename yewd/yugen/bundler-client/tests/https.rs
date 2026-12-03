// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! `submittransfer` and `gettransferstatus` over HTTPS (decision record yugen-bundler-first,
//! rule 4): a TLS bundler on loopback whose certificate a test CA issued (`tests/tls/`, made
//! for this test only: CA certificate, leaf certificate for 127.0.0.1 and the leaf's key). The
//! client trusts that CA through [`Bundler::with_root_pem`]; without it the handshake fails and
//! the bundler counts as unreachable. Basic credentials ride inside the TLS session.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{json, Value};
use yewd_bundler_client::{submit_first, Bundler, Outcome, Status};

const CA: &[u8] = include_bytes!("tls/ca.pem");
const LEAF: &[u8] = include_bytes!("tls/leaf.pem");
const KEY: &[u8] = include_bytes!("tls/leaf.key");

/// A TLS bundler on 127.0.0.1: answers each request by `answer(method, params)` and records
/// (method, Authorization header).
fn tls_bundler(seen: Arc<Mutex<Vec<(String, String)>>>) -> u16 {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(LEAF)
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(sock) = c else { return };
            let seen = seen.clone();
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(cfg).unwrap();
                let mut s = rustls::StreamOwned::new(conn, sock);
                let mut r = BufReader::new(&mut s);
                let (mut len, mut auth) = (0usize, String::new());
                loop {
                    let mut h = String::new();
                    // a failed handshake (an untrusted client) ends here
                    if r.read_line(&mut h).unwrap_or(0) == 0 {
                        return;
                    }
                    if h == "\r\n" {
                        break;
                    }
                    let lower = h.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    if lower.starts_with("authorization:") {
                        auth = h["authorization:".len()..].trim().to_string();
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let method = req["method"].as_str().unwrap_or("").to_string();
                seen.lock().unwrap().push((method.clone(), auth));
                let result = match method.as_str() {
                    "submittransfer" => json!({"accepted": true, "nf1": "ab".repeat(32)}),
                    "gettransferstatus" => {
                        json!({"status": "mined", "height": 7, "txid": "cd".repeat(32)})
                    }
                    _ => Value::Null,
                };
                let out = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
                s.conn.send_close_notify();
                let _ = s.flush();
            });
        }
    });
    port
}

#[test]
fn submit_and_status_over_https() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let port = tls_bundler(seen.clone());
    let url = format!("https://u:p@127.0.0.1:{port}/");

    // the test CA not trusted: the handshake fails, the bundler is unreachable (no verdict)
    let untrusted = Bundler::parse(&url).unwrap();
    assert!(matches!(
        submit_first(std::slice::from_ref(&untrusted), "leaf", "00"),
        Outcome::Unavailable(_)
    ));
    assert!(untrusted.status(&"ab".repeat(32)).is_err());
    assert!(seen.lock().unwrap().is_empty(), "no request got through");

    // trusted: submit and status both work over TLS, credentials sent inside it
    let b = Bundler::parse(&url).unwrap().with_root_pem(CA).unwrap();
    assert_eq!(b.url, format!("https://127.0.0.1:{port}/"));
    match submit_first(std::slice::from_ref(&b), "leaf", "00") {
        Outcome::Accepted { url: u, nf1 } => {
            assert_eq!(u, b.url);
            assert_eq!(nf1, Some("ab".repeat(32)));
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(
        b.status(&"ab".repeat(32)).unwrap(),
        Status::Mined {
            height: Some(7),
            txid: Some("cd".repeat(32))
        }
    );
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
        ["submittransfer", "gettransferstatus"]
    );
    assert!(seen.iter().all(|x| x.1 == "Basic dTpw"));
}

#[test]
fn a_root_must_be_pem() {
    let b = Bundler::parse("https://b.example/").unwrap();
    assert!(b.clone().with_root_pem(b"not a certificate").is_err());
    assert!(b.with_root_pem(CA).is_ok());
}
