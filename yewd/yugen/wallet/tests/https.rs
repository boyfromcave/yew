// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The mailbox hosts over HTTPS (`-yugenhosts=https://…`): endpoint parsing, a local TLS host
//! under a test CA (accepted), and a self-signed or wrong-host certificate (refused). The TLS
//! material is in tests/data/tls (README there). `YUGEN_LIVE_HOST=https://…` adds one read-only
//! call to a real host under the Mozilla roots.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use yewd_yugen::hosts::Pair;
use yewd_yugen::node::{complete, tls_with_roots, Endpoint, Rpc};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/tls/");

fn certs(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(format!("{DATA}{name}.pem")).unwrap().map(|c| c.unwrap()).collect()
}

fn test_ca() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs("ca") {
        roots.add(c).unwrap();
    }
    tls_with_roots(roots)
}

/// A one-connection HTTPS JSON-RPC host serving the leaf `name`; it answers `{"result": "pong"}`
/// and returns the request it read (None: the handshake failed).
fn host(name: &str) -> (u16, std::thread::JoinHandle<Option<String>>) {
    let key = PrivateKeyDer::from_pem_file(format!("{DATA}{name}.key")).unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs(name), key)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), s);
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !complete(&req) {
            match t.read(&mut buf) {
                Ok(0) | Err(_) => return None,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let body = json!({"result": "pong", "error": null, "id": "yugen"}).to_string();
        let _ = write!(t, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        t.conn.send_close_notify();
        let _ = t.flush();
        Some(String::from_utf8_lossy(&req).into_owned())
    });
    (port, h)
}

#[test]
fn endpoints_parse() {
    let e = |s: &str| Endpoint::parse(s).unwrap();
    assert_eq!(
        e("https://fastnet-yugenhost-0.ycash.team"),
        Endpoint { target: "fastnet-yugenhost-0.ycash.team:443".into(), host: "fastnet-yugenhost-0.ycash.team".into(), port: 443, tls: true }
    );
    assert_eq!(e("HTTPS://h.example:8443/").target, "h.example:8443");
    assert!(e("https://h.example:8443").tls);
    let err = Endpoint::parse("http://h.example").unwrap_err();
    assert!(err.contains("http:// only to a loopback address"), "{err}");
    assert_eq!(e("127.0.0.1:18900"), Endpoint { target: "127.0.0.1:18900".into(), host: "127.0.0.1".into(), port: 18900, tls: false });
    assert_eq!(e("https://[::1]:9443"), Endpoint { target: "[::1]:9443".into(), host: "::1".into(), port: 9443, tls: true });
    assert_eq!(e("[::1]:9").target, "[::1]:9");
    for bad in [
        "",
        "h.example",               // bare: needs a port
        "ftp://h.example:21",      // another scheme
        "https://",                // no host
        "https://:443",            // no host
        "https://h.example/path",  // a path
        "https://u@h.example",     // a user part
        "https://h.example:0",     // port 0
        "https://h.example:70000", // not a port
        "https://h.example:x",
        "::1:9",                   // IPv6 without brackets
        "https://[::1",
    ] {
        assert!(Endpoint::parse(bad).is_err(), "{bad} accepted");
    }
}

#[test]
fn plain_http_only_to_loopback() {
    for ok in ["http://127.0.0.1:18900", "http://127.9.9.9", "http://localhost:1", "http://LOCALHOST", "http://[::1]:18900", "http://[::1]"] {
        let ep = Endpoint::parse(ok).unwrap_or_else(|e| panic!("{ok} refused: {e}"));
        assert!(!ep.tls);
    }
    assert_eq!(Endpoint::parse("http://[::1]:9").unwrap().target, "[::1]:9");
    for bad in ["http://h.example", "HTTP://h.example:8080", "http://10.0.0.1:1", "http://128.0.0.1", "http://[::2]:1", "http://[::ffff:127.0.0.1]", "http://localhost.example"] {
        let err = Endpoint::parse(bad).unwrap_err();
        assert!(err.contains("http:// only to a loopback address"), "{bad}: {err}");
    }
    // A mailbox host: plain HTTP (http:// or a bare host:port) to another machine is refused.
    assert!(Pair::new("127.0.0.1:1,[::1]:2").is_ok());
    assert!(Pair::new("http://[::1]:1,http://localhost:2").is_ok());
    for bad in ["h.example:18900,127.0.0.1:1", "127.0.0.1:1,10.0.0.1:2", "127.0.0.1:1,[::2]:2", "http://h.example,https://h.example"] {
        let err = Pair::new(bad).err().unwrap_or_else(|| panic!("{bad} accepted"));
        assert!(err.contains("loopback"), "{bad}: {err}");
    }
    assert!(Pair::new("https://h.example,https://10.0.0.1:8443").is_ok(), "https unchanged");
}

#[test]
fn a_pair_takes_https_and_keeps_the_names() {
    let p = Pair::new("https://fastnet-yugenhost-0.ycash.team, https://fastnet-yugenhost-1.ycash.team").unwrap();
    assert_eq!(p.names, ["https://fastnet-yugenhost-0.ycash.team", "https://fastnet-yugenhost-1.ycash.team"]);
    assert!(p.a.tls.is_some() && p.b.tls.is_some());
    let p = Pair::new("127.0.0.1:18900,http://127.0.0.1:18901").unwrap();
    assert!(p.a.tls.is_none() && p.b.tls.is_none());
    assert_eq!(p.names, ["127.0.0.1:18900", "127.0.0.1:18901"], "plain HTTP is the bare host:port");
    // One host, one name: the short address commits to the canonical spelling.
    let p = Pair::new("HTTPS://Fastnet-YugenHost-0.ycash.team:443/,https://h.example:8443").unwrap();
    assert_eq!(p.names, ["https://fastnet-yugenhost-0.ycash.team", "https://h.example:8443"]);
    let p = Pair::new("http://localhost,https://[::1]:443").unwrap();
    assert_eq!(p.names, ["localhost:80", "https://[::1]"]);
    assert!(Pair::new("https://a.example/x,https://b.example").is_err(), "a malformed host fails at the start");
}

#[test]
fn https_under_the_test_ca_is_accepted() {
    for host_part in ["localhost", "127.0.0.1"] {
        let (port, h) = host("localhost");
        let r = Rpc::checked(&format!("https://{host_part}:{port}"), "", "").unwrap().with_tls(test_ca());
        assert_eq!(r.call("yh_getsyncroots", json!([])).unwrap(), json!("pong"));
        let req = h.join().unwrap().expect("handshake");
        assert!(req.starts_with("POST / HTTP/1.1\r\n") && req.contains(&format!("Host: {host_part}:{port}\r\n")), "{req}");
        assert!(req.contains("\"method\":\"yh_getsyncroots\""));
    }
}

#[test]
fn https_with_a_self_signed_certificate_is_refused() {
    let (port, h) = host("selfsigned");
    let r = Rpc::checked(&format!("https://localhost:{port}"), "", "").unwrap().with_tls(test_ca());
    let e = r.call("yh_getsyncroots", json!([])).unwrap_err();
    assert!(e.message.to_lowercase().contains("certificate"), "{e}");
    assert!(h.join().unwrap().is_none(), "no request reached the host");
}

#[test]
fn https_with_a_certificate_for_another_host_is_refused() {
    let (port, h) = host("wronghost");
    let r = Rpc::checked(&format!("https://localhost:{port}"), "", "").unwrap().with_tls(test_ca());
    let e = r.call("yh_getsyncroots", json!([])).unwrap_err();
    assert!(e.message.to_lowercase().contains("certificate"), "{e}");
    assert!(h.join().unwrap().is_none(), "no request reached the host");
}

/// The default configuration (Mozilla roots) refuses the test CA: no private root is trusted.
#[test]
fn the_default_roots_refuse_the_test_ca() {
    let (port, h) = host("localhost");
    let e = Rpc::checked(&format!("https://localhost:{port}"), "", "").unwrap().call("yh_getsyncroots", json!([])).unwrap_err();
    assert!(e.message.to_lowercase().contains("certificate"), "{e}");
    assert!(h.join().unwrap().is_none());
}

/// An `https` endpoint against a plain-HTTP listener fails; it is never retried as plain HTTP.
#[test]
fn https_never_falls_back_to_http() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut n = 0;
        l.set_nonblocking(false).unwrap();
        let (mut s, _) = l.accept().unwrap();
        n += 1;
        let mut b = [0u8; 512];
        let got = s.read(&mut b).unwrap_or(0);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        drop(s);
        // a second connection would be a fallback: wait briefly for one
        l.set_nonblocking(true).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        if l.accept().is_ok() {
            n += 1;
        }
        (n, b[..got].to_vec())
    });
    let r = Rpc::checked(&format!("https://127.0.0.1:{port}"), "", "").unwrap();
    assert!(r.call("yh_getsyncroots", json!([])).is_err());
    let (n, first) = h.join().unwrap();
    assert_eq!(n, 1, "one connection only");
    assert_eq!(first.first(), Some(&0x16), "the first bytes are a TLS handshake record, not HTTP");
}

/// Read-only, opt-in: `YUGEN_LIVE_HOST=https://fastnet-yugenhost-0.ycash.team`.
#[test]
fn live_host_over_https() {
    let Ok(h) = std::env::var("YUGEN_LIVE_HOST") else { return };
    let r = Rpc::checked(&h, "", "").unwrap();
    // the host's own answer (roots, or its JSON-RPC error before the first boundary) proves the
    // TLS and HTTP path; a transport failure is reported as "<endpoint>: …"
    match r.call("yh_getsyncroots", json!([])) {
        Ok(v) => eprintln!("{h} yh_getsyncroots: h={} n={}", v["h"], v["n"]),
        Err(e) => {
            eprintln!("{h} yh_getsyncroots: the host answered {e}");
            assert!(!e.message.starts_with(&h), "transport failure: {e}");
        }
    }
}

/// The time limit holds within a TLS record that arrives a byte at a time.
#[test]
fn a_slow_tls_record_does_not_hold_a_call() {
    use std::time::{Duration, Instant};
    for list in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut r = Rpc::new(&format!("https://127.0.0.1:{}", l.local_addr().unwrap().port()), "", "");
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.write_all(&[0x16, 3, 3, 0x40, 0]); // a handshake record of 16 KiB
            for _ in 0..160 {
                if s.write_all(&[2]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        r.limits = Some(yewd_yugen::node::Limits { idle: Duration::from_secs(60), until: Some(start + Duration::from_secs(1)), max: 1 << 20 });
        let m = if list { format!("{:?}", r.call_list("x", json!([]), 100, &mut |_| Ok(())).unwrap_err()) } else { r.call("x", json!([])).unwrap_err().message };
        assert!(m.contains("in time") && start.elapsed() < Duration::from_secs(4), "{m} {:?}", start.elapsed());
    }
}
