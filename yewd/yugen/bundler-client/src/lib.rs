// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The wallet side of a Yugen bundler (decision record "Yugen: transfers and deposits go to a
//! bundler first", ycash6 `doc/yugen-bundler-first.md`, rules 2, 4 and 5): the bundler's
//! JSON-RPC `submittransfer {"route", "tx"}` and `gettransferstatus "nf1"` (yugen-bundler
//! `docs/contract.md` §2.1, §2.2).
//!
//! A bundler URL is `https://`, or `http://` to a loopback address (a bundler beside the node);
//! credentials ride in the URL's user part (HTTP basic). Connect 10 s, reply 120 s. The list,
//! credentials included, is never put on a command line (`ps` shows it to every local user):
//! yewd hands it to the engine in [`BUNDLERS_ENV`]. HTTPS trusts the webpki roots, and a root
//! the caller adds ([`Bundler::with_root_pem`]).
//!
//! [`submit_first`] tries the configured bundlers in order, one at a time, and classifies the
//! outcome as rule 5 needs it: an acceptance (`duplicate` among them), a verdict (this bundler
//! refuses the transfer; no further bundler is tried), or "every bundler failed at the transport
//! level or was busy". What a verdict means for the transfer is the caller's rule: the Yugen
//! engine keeps a refused transfer on record and sends its leaf.

use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};

/// Connect timeout (rule 5).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Reply timeout (rule 5).
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(120);
/// Blocks a bundler has to get an accepted transfer mined before the wallet's one leaf
/// fallback (`-yugenbundlerwait`, rule 5).
pub const DEFAULT_WAIT_BLOCKS: u32 = 8;

/// The environment variable the Yugen engine reads its bundlers from (`url[,url]`): never its
/// command line.
pub const BUNDLERS_ENV: &str = "YEWD_YUGEN_BUNDLERS";

/// One configured bundler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundler {
    /// The URL without its user part (what is logged and recorded).
    pub url: String,
    /// `host:port` (for a sandbox's TCP rules).
    pub host_port: String,
    auth: Option<String>,
    /// Further trusted roots (PEM) beside the webpki roots, for HTTPS.
    roots_pem: Vec<u8>,
}

/// What one bundler, or the list, answered to a submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Taken (or already held: `duplicate`).
    Accepted { url: String, nf1: Option<String> },
    /// A verdict on the transfer itself (`malformed`, `bad-proof`, `spent`, `conflict`,
    /// `anchor-window`, `fee-too-low`, a length out of range): the bundler's answer; what it
    /// means for the transfer is the caller's rule.
    Verdict { url: String, reason: String },
    /// Not reached, no answer, `busy`, not bundling or not serving this route: the next
    /// bundler is tried; when every one failed so, the leaf fallback is allowed.
    Unavailable(String),
    /// `capacity` (the pool's value cap reached or its note tree full; ycash6
    /// `doc/yugen-bundler-first.md` ruling 2): temporary, not a verdict. The wallet waits and
    /// submits again ([`submit_first_waiting`]); no leaf fallback, the node would refuse it too.
    Capacity { url: String },
}

/// Between two submissions of a transfer refused for `capacity` (ruling 2).
pub const CAPACITY_RETRY: Duration = Duration::from_secs(30);
/// Submissions of a transfer refused for `capacity` before the wallet gives up (about ten
/// minutes, a few blocks).
pub const CAPACITY_ATTEMPTS: u32 = 20;

/// A bundler's `gettransferstatus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Mined {
        height: Option<u32>,
        txid: Option<String>,
    },
    Dropped(String),
    Unknown,
}

/// `host` (brackets allowed) is `localhost`, 127.0.0.0/8 or `::1`: the one place plain HTTP is
/// allowed (bundler URLs here, mailbox hosts in yewd-yugen's `node::Endpoint`).
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

impl Bundler {
    /// Parses and checks one URL (rule 4).
    pub fn parse(s: &str) -> Result<Bundler, String> {
        let s = s.trim();
        let (scheme, rest) = s
            .split_once("://")
            .ok_or_else(|| format!("bundler {s}: not a URL"))?;
        let scheme = scheme.to_ascii_lowercase();
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (user, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        if hostport.is_empty() {
            return Err(format!("bundler {s}: no host"));
        }
        let (host, port) = match hostport
            .rsplit_once(':')
            .filter(|(h, p)| !p.contains(']') && !h.is_empty())
        {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| format!("bundler {s}: the port"))?,
            ),
            None => (hostport, if scheme == "https" { 443 } else { 80 }),
        };
        match scheme.as_str() {
            "https" => {}
            "http" if is_loopback(host) => {}
            "http" => {
                return Err(format!(
                    "bundler {}: http:// only to a loopback address; use https://",
                    strip_user(s)
                ))
            }
            _ => {
                return Err(format!(
                    "bundler {s}: https:// (or http:// to a loopback address)"
                ))
            }
        }
        let auth = user.map(|u| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(u)
            )
        });
        Ok(Bundler {
            url: format!("{scheme}://{hostport}{path}"),
            host_port: format!("{host}:{port}"),
            auth,
            roots_pem: Vec::new(),
        })
    }

    /// This bundler with `pem` (one or more certificates) trusted as roots beside the webpki
    /// roots: a bundler with a certificate of its own CA (a test network's).
    pub fn with_root_pem(mut self, pem: &[u8]) -> Result<Bundler, String> {
        Self::roots(pem)?;
        self.roots_pem = pem.to_vec();
        Ok(self)
    }

    fn roots(pem: &[u8]) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
        use rustls::pki_types::pem::PemObject;
        let c = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("bundler root: not PEM certificates ({e:?})"))?;
        if c.is_empty() {
            return Err("bundler root: no certificate".into());
        }
        Ok(c)
    }

    fn tls(&self) -> Option<std::sync::Arc<rustls::ClientConfig>> {
        if self.roots_pem.is_empty() {
            return None;
        }
        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for c in Self::roots(&self.roots_pem).ok()? {
            store.add(c).ok()?;
        }
        let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(store)
        .with_no_client_auth();
        Some(std::sync::Arc::new(cfg))
    }

    /// One JSON-RPC call: `Ok(result)`, `Err(Ok((code, message)))` for a JSON-RPC error,
    /// `Err(Err((text, sent)))` for a transport failure; `sent`: the request may have arrived.
    #[allow(clippy::type_complexity)]
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, Result<(i64, String), (String, bool)>> {
        let mut agent = ureq::AgentBuilder::new()
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(REPLY_TIMEOUT)
            .timeout_write(REPLY_TIMEOUT)
            .redirects(0);
        if let Some(t) = self.tls() {
            agent = agent.tls_config(t);
        }
        let agent = agent.build();
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut req = agent
            .post(&self.url)
            .set("Content-Type", "application/json");
        if let Some(a) = &self.auth {
            req = req.set("Authorization", a);
        }
        let resp = match req.send_string(&body) {
            Ok(r) => r,
            // a JSON-RPC error is often sent with HTTP 500: read its body
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                return match serde_json::from_str::<Value>(&text) {
                    Ok(v) if v["error"].is_object() => Err(Ok((
                        v["error"]["code"].as_i64().unwrap_or(-1),
                        v["error"]["message"].as_str().unwrap_or("").to_string(),
                    ))),
                    _ => Err(Err((format!("{}: HTTP {code}", self.url), true))),
                };
            }
            Err(e) => {
                use ureq::ErrorKind::{ConnectionFailed, Dns};
                let sent = !matches!(e.kind(), ConnectionFailed | Dns);
                return Err(Err((e.to_string(), sent)));
            }
        };
        let text = resp
            .into_string()
            .map_err(|e| Err((format!("{}: {e}", self.url), true)))?;
        let v: Value =
            serde_json::from_str(&text).map_err(|e| Err((format!("{}: {e}", self.url), true)))?;
        if v["error"].is_object() {
            return Err(Ok((
                v["error"]["code"].as_i64().unwrap_or(-1),
                v["error"]["message"].as_str().unwrap_or("").to_string(),
            )));
        }
        Ok(v["result"].clone())
    }

    /// `submittransfer {"route", "tx"}` to this bundler.
    pub fn submit(&self, route: &str, tx_hex: &str) -> Outcome {
        self.submit_held(route, tx_hex).0
    }

    /// [`Bundler::submit`], and whether this bundler may hold the transfer although it did not
    /// say so: anything but a connection that never stood, `busy`, `wrong-route` or a refusal.
    fn submit_held(&self, route: &str, tx_hex: &str) -> (Outcome, bool) {
        let url = self.url.clone();
        match self.call("submittransfer", json!([{"route": route, "tx": tx_hex}])) {
            Ok(v) => {
                let held = v["accepted"].as_bool() != Some(false);
                (classify(url, &v), held)
            }
            // -32602: a length out of range (contract §1.3), a verdict on the bytes
            Err(Ok((-32602, m))) => {
                let reason = format!("malformed: {m}");
                (Outcome::Verdict { url, reason }, false)
            }
            Err(Ok((code, m))) => {
                let m = format!("{url}: error {code}: {m}");
                (Outcome::Unavailable(m), true)
            }
            Err(Err((t, sent))) => (Outcome::Unavailable(t), sent),
        }
    }

    /// `gettransferstatus "nf1"`; `Err` when the bundler could not be asked.
    pub fn status(&self, nf1: &str) -> Result<Status, String> {
        let v = self
            .call("gettransferstatus", json!([nf1]))
            .map_err(|e| match e {
                Ok((c, m)) => format!("{}: error {c}: {m}", self.url),
                Err((t, _)) => t,
            })?;
        Ok(parse_status(&v))
    }
}

/// A `submittransfer` result (contract §2.1).
pub fn classify(url: String, v: &Value) -> Outcome {
    let reason = v["reason"].as_str().unwrap_or("").to_string();
    let nf1 = v["nf1"].as_str().map(String::from);
    if v["accepted"].as_bool() == Some(true) || reason == "duplicate" {
        return Outcome::Accepted { url, nf1 };
    }
    // only `accepted: false` is a refusal
    if v["accepted"].as_bool().is_none() {
        return Outcome::Unavailable(format!("{url}: no answer"));
    }
    match reason.as_str() {
        // ruling 2: temporary, the pool's state; the wallet waits and submits again
        "capacity" => Outcome::Capacity { url },
        // not a verdict on the transfer: this bundler cannot take it now (or not this route)
        "busy" | "wrong-route" | "" => Outcome::Unavailable(format!(
            "{url}: {}",
            if reason.is_empty() {
                "no answer"
            } else {
                &reason
            }
        )),
        _ => Outcome::Verdict { url, reason },
    }
}

/// A `gettransferstatus` result (contract §2.2).
pub fn parse_status(v: &Value) -> Status {
    match v["status"]
        .as_str()
        .or_else(|| v["state"].as_str())
        .unwrap_or("unknown")
    {
        "mined" => Status::Mined {
            height: v["height"].as_u64().and_then(|h| u32::try_from(h).ok()),
            txid: v["txid"].as_str().map(String::from),
        },
        "dropped" => Status::Dropped(v["reason"].as_str().unwrap_or("dropped").to_string()),
        "pending" | "in-bundle-candidate" | "mempool" => Status::Pending,
        _ => Status::Unknown,
    }
}

fn strip_user(s: &str) -> String {
    match (s.split_once("://"), s.rfind('@')) {
        (Some((sc, rest)), Some(_)) => {
            format!("{sc}://{}", rest.rsplit_once('@').map_or(rest, |x| x.1))
        }
        _ => s.to_string(),
    }
}

/// `-yugenbundler=<url>[,<url>...]` (rule 4): every URL checked; an empty list for none.
pub fn parse_list(s: &str) -> Result<Vec<Bundler>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(Bundler::parse)
        .collect()
}

/// Rule 4 and 5: the bundlers in order, the first acceptance or verdict wins; never fanned out.
/// With none configured: [`Outcome::Unavailable`] ("no bundler configured"). A refusal is no
/// verdict once an earlier bundler may hold the transfer (it can refuse the copy as spent):
/// [`Outcome::Unavailable`], and the caller goes on following the transfer.
pub fn submit_first(list: &[Bundler], route: &str, tx_hex: &str) -> Outcome {
    submit_round(list, route, tx_hex, &mut false)
}

/// [`submit_first`]; `held`: a bundler may hold the transfer from this round or an earlier one.
fn submit_round(list: &[Bundler], route: &str, tx_hex: &str, held: &mut bool) -> Outcome {
    let mut why = Vec::new();
    for b in list {
        let (out, may) = b.submit_held(route, tx_hex);
        match out {
            Outcome::Unavailable(m) => why.push(m),
            Outcome::Verdict { url, reason } if *held => why.push(format!("{url}: {reason}")),
            done => return done,
        }
        *held |= may;
    }
    if why.is_empty() {
        why.push("no bundler configured".into());
    }
    Outcome::Unavailable(why.join("; "))
}

/// [`submit_first`], submitted again every `every` while the answer is [`Outcome::Capacity`],
/// at most `attempts` times in all (ruling 2); the last answer otherwise.
pub fn submit_first_waiting(
    list: &[Bundler],
    route: &str,
    tx_hex: &str,
    attempts: u32,
    every: Duration,
) -> Outcome {
    let (mut n, mut held) = (0, false);
    loop {
        n += 1;
        match submit_round(list, route, tx_hex, &mut held) {
            Outcome::Capacity { url } if n < attempts => {
                eprintln!("yewd-yugen: the bundler {url} refused for capacity (temporary); submitting again in {} s", every.as_secs());
                std::thread::sleep(every);
            }
            Outcome::Capacity { url } if held => {
                return Outcome::Unavailable(format!("{url}: capacity"));
            }
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(Bundler::parse("https://b.example/rpc").is_ok());
        let b = Bundler::parse("https://u:p@b.example:8443/").unwrap();
        assert_eq!(b.url, "https://b.example:8443/");
        assert_eq!(b.host_port, "b.example:8443");
        assert_eq!(b.auth.as_deref(), Some("Basic dTpw"));
        assert_eq!(
            Bundler::parse("http://127.0.0.1:9000").unwrap().host_port,
            "127.0.0.1:9000"
        );
        assert!(Bundler::parse("http://localhost:9000").is_ok());
        assert!(Bundler::parse("http://[::1]:9000").is_ok());
        assert!(Bundler::parse("http://b.example:9000").is_err());
        assert!(Bundler::parse("ftp://b.example").is_err());
        assert!(parse_list("").unwrap().is_empty());
    }

    #[test]
    fn outcomes() {
        let u = || "x".to_string();
        assert!(matches!(
            classify(u(), &json!({"accepted": true})),
            Outcome::Accepted { .. }
        ));
        assert!(matches!(
            classify(u(), &json!({"accepted": false, "reason": "duplicate"})),
            Outcome::Accepted { .. }
        ));
        assert!(matches!(
            classify(u(), &json!({"accepted": false, "reason": "busy"})),
            Outcome::Unavailable(_)
        ));
        assert!(matches!(
            classify(u(), &json!({"accepted": false, "reason": "capacity"})),
            Outcome::Capacity { .. }
        ));
        assert!(matches!(
            classify(u(), &json!({"accepted": false, "reason": "bad-proof"})),
            Outcome::Verdict { .. }
        ));
        assert_eq!(
            parse_status(&json!({"status": "dropped", "reason": "evicted"})),
            Status::Dropped("evicted".into())
        );
        assert_eq!(
            parse_status(&json!({"status": "mined", "height": 5})),
            Status::Mined {
                height: Some(5),
                txid: None
            }
        );
    }

    /// A bundler that answers every request with the result `answer`, or closes the connection
    /// after reading it.
    fn stub(answer: Option<Value>) -> Bundler {
        stub_raw(answer.map(|a| json!({ "result": a })))
    }

    /// [`stub`] with the whole JSON-RPC answer.
    fn stub_raw(answer: Option<Value>) -> Bundler {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let (mut len, mut h) = (0, String::new());
                while r.read_line(&mut h).unwrap_or(0) > 2 {
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    h.clear();
                }
                r.read_exact(&mut vec![0; len]).unwrap();
                if let Some(a) = &answer {
                    let a = a.to_string();
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{a}",
                        a.len()
                    );
                }
            }
        });
        Bundler::parse(&url).unwrap()
    }

    #[test]
    fn a_refusal_is_final_only_if_no_other_bundler_may_hold_the_transfer() {
        let refuses = |why: &str| stub(Some(json!({"accepted": false, "reason": why})));
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            Bundler::parse(&format!("http://{}/", l.local_addr().unwrap())).unwrap()
        };
        let send = |list: &[Bundler]| submit_first_waiting(list, "leaf", "00", 2, Duration::ZERO);
        for first in [closed, refuses("busy")] {
            let list = [first.clone(), refuses("conflict")];
            assert!(matches!(send(&list), Outcome::Verdict { .. }));
            let list = [first, refuses("capacity")];
            assert!(matches!(send(&list), Outcome::Capacity { .. }));
        }
        for why in ["conflict", "capacity"] {
            let list = [stub(None), refuses(why)];
            assert!(matches!(send(&list), Outcome::Unavailable(m) if m.contains(why)));
        }
        let list = [stub(None), stub(Some(json!({"accepted": true})))];
        assert!(matches!(send(&list), Outcome::Accepted { .. }));
    }

    /// Anything but a stated refusal may be an acceptance: a later bundler's refusal is then no
    /// verdict.
    #[test]
    fn an_answer_that_is_no_refusal_may_be_an_acceptance() {
        let refuses = || stub(Some(json!({"accepted": false, "reason": "conflict"})));
        let send = |first: Bundler| submit_first(&[first, refuses()], "leaf", "00");
        for result in [
            json!(null),
            json!([]),
            json!({"reason": "conflict"}),
            json!({"accepted": "no", "reason": "spent"}),
        ] {
            assert!(
                matches!(classify("x".into(), &result), Outcome::Unavailable(_)),
                "{result}"
            );
            assert!(
                matches!(send(stub(Some(result.clone()))), Outcome::Unavailable(_)),
                "{result}"
            );
        }
        let error = |code: i64| stub_raw(Some(json!({"error": {"code": code, "message": "no"}})));
        assert!(matches!(send(error(-26)), Outcome::Unavailable(m) if m.contains("conflict")));
        // a refusal of the bytes themselves: final
        assert!(
            matches!(send(error(-32602)), Outcome::Verdict { reason, .. } if reason.contains("malformed"))
        );
    }
}
