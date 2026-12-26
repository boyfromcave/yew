// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! A minimal JSON-RPC 1.0 client over HTTP/1.1 for ycashd, yewd and the Yugen mailbox hosts.
//! An endpoint is `https://host[:port]` (TLS through rustls: SNI, the certificate checked against
//! the Mozilla roots of `webpki-roots`, the bundle yew-core uses), `http://host[:port]` (loopback only) or a bare
//! `host:port` (plain HTTP, for a node or a local test host). An `https` endpoint is never tried
//! over plain HTTP.

use std::cell::Cell;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;

use base64::Engine;
use serde_json::{json, Value};

/// Where an endpoint string points: the TCP target and, for `https`, the TLS server name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `host:port`, what is connected to (and the `Host` header).
    pub target: String,
    /// The host part, without brackets (the TLS server name, checked against the certificate).
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Endpoint {
    /// `https://host[:port][/]` (port 443 by default), `http://host[:port][/]` (port 80, a loopback
    /// host only), or a bare `host:port`. A path, a user part or another scheme is refused.
    pub fn parse(s: &str) -> Result<Endpoint, String> {
        let s = s.trim();
        let bad = |why: &str| format!("{s}: {why} (https://host[:port], http://host[:port] or host:port)");
        let (tls, rest, default) = if let Some(r) = strip_scheme(s, "https://") {
            (true, r, Some(443))
        } else if let Some(r) = strip_scheme(s, "http://") {
            (false, r, Some(80))
        } else if s.contains("://") {
            return Err(bad("unsupported scheme"));
        } else {
            (false, s, None)
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() || rest.contains(['/', '?', '#', '@']) || rest.contains(char::is_whitespace) {
            return Err(bad("a host and port only"));
        }
        // [v6]:port, [v6], host:port, host
        let (host, port) = if let Some(r) = rest.strip_prefix('[') {
            let (h, after) = r.split_once(']').ok_or_else(|| bad("unclosed ["))?;
            match after {
                "" => (h, None),
                p => (h, Some(p.strip_prefix(':').ok_or_else(|| bad("junk after ]"))?)),
            }
        } else {
            match rest.rsplit_once(':') {
                Some((h, _)) if h.contains(':') => return Err(bad("an IPv6 address needs [ ]")),
                Some((h, p)) => (h, Some(p)),
                None => (rest, None),
            }
        };
        let port = match port {
            Some(p) => p.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(|| bad("the port"))?,
            None => default.ok_or_else(|| bad("a port"))?,
        };
        if host.is_empty() {
            return Err(bad("the host"));
        }
        if default == Some(80) && !yewd_bundler_client::is_loopback(host) {
            return Err(format!("{s}: http:// only to a loopback address (127.0.0.0/8, ::1, localhost); use https://"));
        }
        let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        Ok(Endpoint { target, host: host.to_string(), port, tls })
    }
}

impl Endpoint {
    /// The one spelling a short address commits to (spec §12.1 hosts field): `https://host` with
    /// `:port` only when it is not 443, and plain HTTP as the bare `host:port` (`http://` and its
    /// default port 80 written out); the host lowercased. Two spellings of one host are one name,
    /// so `-yugenhosts=HTTPS://H.example:443/` and `https://h.example` give the same address, and a
    /// bare `host:port` (every address made before HTTPS) keeps its bytes.
    pub fn canonical(&self) -> String {
        let h = self.host.to_ascii_lowercase();
        let h = if h.contains(':') { format!("[{h}]") } else { h };
        match (self.tls, self.port) {
            (true, 443) => format!("https://{h}"),
            (true, p) => format!("https://{h}:{p}"),
            (false, p) => format!("{h}:{p}"),
        }
    }
}

fn strip_scheme<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    (s.len() >= scheme.len() && s[..scheme.len()].eq_ignore_ascii_case(scheme)).then(|| &s[scheme.len()..])
}

/// The client configuration of every `https` endpoint: the Mozilla roots (`webpki-roots`), the
/// ring provider, TLS 1.2 and 1.3 (rustls' safe defaults).
pub fn default_tls() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        tls_with_roots(roots)
    })
    .clone()
}

/// A client configuration trusting `roots` only (tests: a local CA).
pub fn tls_with_roots(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[derive(Clone, Debug)]
pub struct Rpc {
    /// The endpoint as given (messages; the mailbox hosts' names).
    pub addr: String,
    /// `None`: the endpoint did not parse (every call fails with the reason in `bad`).
    pub ep: Option<Endpoint>,
    bad: Option<String>,
    /// For an `https` endpoint: the TLS client configuration.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub auth: String,
    /// The node behind yewd's relay (decision record Y-W13, second review round): the calls go
    /// to the façade on the inherited line, which makes the few it allows on its own
    /// connection. The engine then holds no credential of the node and opens no connection to it.
    pub via: Option<std::sync::Arc<std::sync::Mutex<crate::account::Relay>>>,
    /// With `via`: the façade says its node is on this host.
    pub local: bool,
    /// The longest a mailbox host may keep a call waiting (a node's calls have no limit).
    pub limits: Option<Limits>,
}

/// What bounds a call to a mailbox host.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest a connection may take, and the longest without a byte of the answer.
    pub idle: Duration,
    /// When every call of this run must be over.
    pub until: Option<Instant>,
    /// The largest answer read, bytes.
    pub max: usize,
}

impl Limits {
    /// How long the next read (or the connection) may still wait.
    fn wait(&self) -> std::io::Result<Duration> {
        let left = self.until.map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(self.idle);
        match left.min(self.idle) {
            Duration::ZERO => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no time left in this run")),
            d => Ok(d),
        }
    }
}

/// The longest text of another machine (a mailbox host, a bundler) kept in the state or shown.
pub const FOREIGN_TEXT_MAX: usize = 200;

/// `s` as one line of at most `max` characters: control characters, line separators and the
/// characters that hide or reorder text are replaced by a space.
pub fn clip_to(s: &str, max: usize) -> String {
    let odd = |c: char| c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    let mut it = s.chars().map(|c| if odd(c) { ' ' } else { c });
    let mut out: String = it.by_ref().take(max).collect();
    if it.next().is_some() {
        out.push_str("...");
    }
    out
}

/// [`clip_to`] at [`FOREIGN_TEXT_MAX`].
pub fn clip(s: &str) -> String {
    clip_to(s, FOREIGN_TEXT_MAX)
}

#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}
impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "rpc error {}: {}", self.code, self.message)
    }
}

impl Rpc {
    pub fn new(addr: &str, user: &str, pass: &str) -> Self {
        let (ep, bad) = match Endpoint::parse(addr) {
            Ok(e) => (Some(e), None),
            Err(e) => (None, Some(e)),
        };
        let tls = ep.as_ref().filter(|e| e.tls).map(|_| default_tls());
        Rpc { addr: addr.into(), ep, bad, tls, auth: base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")), via: None, local: false, limits: None }
    }
    /// An endpoint that must parse (`-yugenhosts`).
    pub fn checked(addr: &str, user: &str, pass: &str) -> Result<Self, String> {
        let r = Self::new(addr, user, pass);
        match r.bad.clone() {
            Some(e) => Err(e),
            None => Ok(r),
        }
    }
    /// The same endpoint with `tls` as its TLS client configuration (an `https` endpoint only).
    pub fn with_tls(mut self, tls: Arc<rustls::ClientConfig>) -> Self {
        if self.tls.is_some() {
            self.tls = Some(tls);
        }
        self
    }
    /// The node through yewd's relay `relay`; `local`: the façade's node is on this host.
    pub fn relayed(relay: crate::account::Relay, local: bool) -> Self {
        Rpc { addr: "relay".into(), ep: None, bad: None, tls: None, auth: String::new(), via: Some(std::sync::Arc::new(std::sync::Mutex::new(relay))), local, limits: None }
    }
    pub fn from_cookie(addr: &str, cookie: &str) -> std::io::Result<Self> {
        let c = std::fs::read_to_string(cookie)?;
        let (u, p) = c.trim().split_once(':').unwrap_or(("", ""));
        Ok(Self::new(addr, u, p))
    }
    /// The node is on this host (127.0.0.0/8, ::1 or "localhost"): a query to it reveals nothing to
    /// another machine.
    pub fn is_loopback(&self) -> bool {
        use std::net::ToSocketAddrs;
        if self.via.is_some() {
            return self.local;
        }
        let Some(ep) = &self.ep else { return false };
        match ep.target.to_socket_addrs() {
            Ok(mut a) => {
                let v: Vec<_> = a.by_ref().collect();
                !v.is_empty() && v.iter().all(|x| x.ip().is_loopback())
            }
            Err(_) => false,
        }
    }
    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        if let Some(r) = &self.via {
            // {"op":"node"} is answered {"result": v} or {"error": {"code", "message"}} (the node's
            // own error), or refused by the façade (not a call the engine may make)
            let v = r
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .call(&json!({"op": "node", "method": method, "params": params}))
                .map_err(|e| RpcError { code: -1, message: format!("{method}: {e}") })?;
            return match v.get("error") {
                Some(e) if !e.is_null() => Err(RpcError { code: e["code"].as_i64().unwrap_or(-1), message: e["message"].as_str().unwrap_or("").into() }),
                _ => Ok(v["result"].clone()),
            };
        }
        let resp = exchange(self.stream()?, &self.request(method, &params)?, self.limits).map_err(|e| self.io(e))?;
        let text = String::from_utf8_lossy(&resp);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_string() };
        let v: Reply = serde_json::from_str(&body).map_err(|_| RpcError { code: -1, message: format!("{}: {}", method, head.lines().next().unwrap_or("")) })?;
        match v.error {
            Some(e) => Err(RpcError { code: e.code.unwrap_or(-1), message: e.message.unwrap_or_default() }),
            None => Ok(v.result),
        }
    }
    fn io(&self, e: std::io::Error) -> RpcError {
        RpcError { code: -1, message: format!("{}: {e}", self.addr) }
    }
    fn endpoint(&self) -> Result<&Endpoint, RpcError> {
        self.ep.as_ref().ok_or_else(|| RpcError { code: -1, message: self.bad.clone().unwrap_or_default() })
    }
    fn request(&self, method: &str, params: &Value) -> Result<String, RpcError> {
        let body = json!({"jsonrpc": "1.0", "id": "yugen", "method": method, "params": params}).to_string();
        Ok(format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.endpoint()?.target,
            self.auth,
            body.len(),
            body
        ))
    }
    /// A new connection to the endpoint, inside TLS for an `https` one.
    fn stream(&self) -> Result<Box<dyn Stream>, RpcError> {
        let ep = self.endpoint()?;
        // (the limits hold below TLS, whose own reads go on until a record is whole)
        let s = Timed { s: self.connect(&ep.target).map_err(|e| self.io(e))?, limits: self.limits };
        match (&self.tls, ep.tls) {
            (Some(cfg), true) => {
                let name = ServerName::try_from(ep.host.clone()).map_err(|e| RpcError { code: -1, message: format!("{}: {e}", self.addr) })?;
                let conn = rustls::ClientConnection::new(cfg.clone(), name).map_err(|e| RpcError { code: -1, message: format!("{}: {e}", self.addr) })?;
                Ok(Box::new(rustls::StreamOwned::new(conn, s)))
            }
            (_, true) => Err(RpcError { code: -1, message: format!("{}: no TLS configuration", self.addr) }),
            _ => Ok(Box::new(s)),
        }
    }
    /// [`Rpc::call`] for a result that is a list, item by item: `item_max` bounds the text of each
    /// item, `limits` the rest of the answer; the number of items has no limit. `Ok` only when the
    /// whole answer was read. Not for a relayed node.
    pub fn call_list(&self, method: &str, params: Value, item_max: usize, item: &mut dyn FnMut(Value) -> Result<(), String>) -> Result<(), ListError> {
        let link = |e: RpcError| ListError::Link(e.message);
        let req = self.request(method, &params).map_err(link)?;
        let mut s = self.stream().map_err(link)?;
        let io = |e: std::io::Error| ListError::Link(self.io(e).message);
        s.write_all(req.as_bytes()).and_then(|_| s.flush()).map_err(io)?;
        let rest = self.limits.map_or(usize::MAX, |l| l.max);
        let left = Cell::new(rest);
        let mut body = Body { s: BufReader::with_capacity(1 << 16, s), part: Part::ToEnd, left: &left, over: Cell::new(false) };
        let status = body.head().map_err(io)?;
        let mut stopped = None;
        let mut error = None;
        let mut listed = false;
        let read = {
            let mut de = serde_json::Deserializer::from_reader(&mut body);
            let v = Answer { left: &left, item_max, rest, item, stopped: &mut stopped, error: &mut error, listed: &mut listed };
            serde::Deserializer::deserialize_map(&mut de, v)
        };
        if let Some(m) = stopped {
            return Err(ListError::Bad(m));
        }
        if body.over.get() {
            return Err(ListError::Bad(format!("{method}: a part of the answer is too large")));
        }
        match read {
            Err(e) if e.is_data() => Err(ListError::Bad(format!("{method}: the answer is not a list"))),
            Err(e) if e.is_syntax() => Err(ListError::Link(format!("{method}: {status}"))),
            Err(e) => Err(ListError::Link(format!("{}: {e}", self.addr))),
            Ok(()) if error.is_some() => Err(ListError::Refused(error.and_then(|e| e.message).unwrap_or_default())),
            Ok(()) if !listed => Err(ListError::Bad(format!("{method}: the answer is not a list"))),
            Ok(()) => Ok(()),
        }
    }
    fn connect(&self, target: &str) -> std::io::Result<TcpStream> {
        use std::net::ToSocketAddrs;
        let Some(l) = self.limits else { return TcpStream::connect(target) };
        let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no address");
        for a in target.to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, l.wait()?) {
                Ok(s) => {
                    let w = l.wait()?;
                    s.set_read_timeout(Some(w))?;
                    s.set_write_timeout(Some(w))?;
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// Why [`Rpc::call_list`] did not read a whole list.
#[derive(Debug)]
pub enum ListError {
    /// The connection, or the time: the same question can be answered another time.
    Link(String),
    /// The other side's error object: its message.
    Refused(String),
    /// The answer is not what was asked for, or `item` refused an item (its own words).
    Bad(String),
}

/// The largest `error` of an answer that [`Rpc::call_list`] reads, bytes.
const ERROR_MAX: usize = 1 << 16;

/// A JSON-RPC answer. Of `error` only these two fields are kept: the rest is another machine's
/// and can take many times its text in memory.
#[derive(serde::Deserialize)]
struct Reply {
    #[serde(default)]
    result: Value,
    #[serde(default)]
    error: Option<ErrorObject>,
}
#[derive(serde::Deserialize)]
struct ErrorObject {
    code: Option<i64>,
    message: Option<String>,
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// A connection on which every read and write ends with the run ([`Limits`]).
struct Timed {
    s: TcpStream,
    limits: Option<Limits>,
}
impl Timed {
    fn io<T>(&mut self, f: impl FnOnce(&mut TcpStream) -> std::io::Result<T>) -> std::io::Result<T> {
        use std::io::{Error, ErrorKind};
        let late = |e: Error| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => Error::new(ErrorKind::TimedOut, "no answer in time"),
            _ => e,
        };
        if let Some(l) = self.limits {
            let w = Some(l.wait().map_err(late)?);
            self.s.set_read_timeout(w)?;
            self.s.set_write_timeout(w)?;
        }
        f(&mut self.s).map_err(late)
    }
}
impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.io(|s| s.read(buf))
    }
}
impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.io(|s| s.write(buf))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

/// Where the body of an HTTP answer ends.
enum Part {
    /// After so many bytes.
    Length(u64),
    /// With the last chunk; so many bytes are left of this one (`None`: before the first).
    Chunk(Option<u64>),
    /// With the connection.
    ToEnd,
}

/// The body of an HTTP answer as it arrives; at most `left` bytes more are read.
struct Body<'a> {
    s: BufReader<Box<dyn Stream>>,
    part: Part,
    left: &'a Cell<usize>,
    over: Cell<bool>,
}
impl Body<'_> {
    /// One line of the framing, without its end.
    fn line(&mut self) -> std::io::Result<String> {
        let (mut l, mut b) = (Vec::new(), [0u8]);
        while !l.ends_with(b"\n") {
            if l.len() >= 1 << 13 {
                return Err(std::io::Error::other("not an HTTP answer"));
            }
            self.s.read_exact(&mut b)?;
            l.push(b[0]);
        }
        Ok(String::from_utf8_lossy(&l).trim_end().to_string())
    }
    /// Reads the head; the status line.
    fn head(&mut self) -> std::io::Result<String> {
        let status = self.line()?;
        for _ in 0..200 {
            let l = self.line()?.to_ascii_lowercase();
            if l.is_empty() {
                return Ok(status);
            }
            if l.starts_with("transfer-encoding:") && l.contains("chunked") {
                self.part = Part::Chunk(None);
            } else if let (Part::ToEnd, Some(Ok(n))) = (&self.part, l.strip_prefix("content-length:").map(|v| v.trim().parse())) {
                self.part = Part::Length(n);
            }
        }
        Err(std::io::Error::other("not an HTTP answer"))
    }
}
impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left.get() == 0 {
            self.over.set(true);
            return Err(std::io::Error::other("the answer is too large"));
        }
        if let Part::Chunk(k @ (None | Some(0))) = self.part {
            if k.is_some() {
                self.line()?; // the end of the chunk before
            }
            let l = self.line()?;
            let n = u64::from_str_radix(l.split(';').next().unwrap_or("").trim(), 16).map_err(|_| std::io::Error::other("a malformed chunk"))?;
            // (after the last chunk nothing more is read)
            self.part = if n == 0 { Part::Length(0) } else { Part::Chunk(Some(n)) };
        }
        let here = match self.part {
            Part::Length(n) | Part::Chunk(Some(n)) => n,
            _ => u64::MAX,
        };
        let most = buf.len().min(self.left.get()).min(usize::try_from(here).unwrap_or(usize::MAX));
        let n = self.s.read(&mut buf[..most])?;
        if let Part::Length(x) | Part::Chunk(Some(x)) = &mut self.part {
            *x -= n as u64;
        }
        self.left.set(self.left.get() - n);
        Ok(n)
    }
}

/// The JSON-RPC answer of [`Rpc::call_list`]: `result`, item by item, and `error`.
struct Answer<'a> {
    left: &'a Cell<usize>,
    item_max: usize,
    rest: usize,
    item: &'a mut dyn FnMut(Value) -> Result<(), String>,
    stopped: &'a mut Option<String>,
    error: &'a mut Option<ErrorObject>,
    listed: &'a mut bool,
}
impl<'de> serde::de::Visitor<'de> for Answer<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON-RPC answer")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(mut self, mut m: A) -> Result<(), A::Error> {
        while let Some(k) = m.next_key::<String>()? {
            match k.as_str() {
                "result" => m.next_value_seed(Items(&mut self))?,
                "error" => {
                    self.left.set(self.rest.min(ERROR_MAX));
                    *self.error = m.next_value()?;
                    self.left.set(self.rest);
                }
                _ => {
                    m.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}
struct Items<'a, 'b>(&'a mut Answer<'b>);
impl<'de> serde::de::DeserializeSeed<'de> for Items<'_, '_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> serde::de::Visitor<'de> for Items<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a list")
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(()) // (null, beside an error)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        let a = self.0;
        a.left.set(a.item_max);
        while let Some(v) = s.next_element::<Value>()? {
            if let Err(m) = (a.item)(v) {
                *a.stopped = Some(m);
                return Err(serde::de::Error::custom("refused"));
            }
            a.left.set(a.item_max);
        }
        a.left.set(a.rest);
        *a.listed = true;
        Ok(())
    }
}

/// Writes `req` and reads the answer to the end of the connection. Over TLS a peer that closes
/// without `close_notify` is accepted only when the answer is complete (its `Content-Length`, or
/// the last chunk), so a truncated answer is never taken for a whole one. An answer that is not
/// whole within `limits` (its time, its size) is an error, however steadily it arrives.
fn exchange<S: Read + Write>(mut s: S, req: &str, limits: Option<Limits>) -> std::io::Result<Vec<u8>> {
    s.write_all(req.as_bytes())?;
    s.flush()?;
    let mut resp = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return Ok(resp),
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && complete(&resp) => return Ok(resp),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer in time"));
            }
            Err(e) => return Err(e),
        }
        if limits.is_some_and(|l| resp.len() > l.max) {
            return Err(std::io::Error::other("the answer is too large"));
        }
        if limits.and_then(|l| l.until).is_some_and(|t| Instant::now() >= t) {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the answer was not complete in time"));
        }
    }
}

/// An HTTP/1.1 answer whose body is all there.
pub fn complete(resp: &[u8]) -> bool {
    let Some(i) = resp.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&resp[..i]).to_ascii_lowercase();
    let body = &resp[i + 4..];
    if head.contains("transfer-encoding: chunked") {
        return body.ends_with(b"0\r\n\r\n");
    }
    head.lines()
        .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
        .is_some_and(|n| body.len() >= n)
}

fn dechunk(b: &str) -> String {
    let mut out = String::new();
    let mut rest = b;
    while let Some((len, r)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(len.trim(), 16).unwrap_or(0);
        if n == 0 || r.len() < n {
            break;
        }
        out.push_str(&r[..n]);
        rest = r[n..].trim_start_matches("\r\n");
    }
    out
}
