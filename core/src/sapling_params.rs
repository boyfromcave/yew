// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The Sapling proving parameters (yew-shielded plan S0-2): `sapling-spend.params` (47,958,396
//! bytes) and `sapling-output.params` (3,592,860 bytes), the Groth16 parameters of the Sapling
//! MPC that every Ycash node and wallet proves with (Ycash inherited Sapling unchanged; ycashd
//! 4.5.0's `fetch-params.sh` fetches the same two files, ycashd 6.21.0 links them in). Only a
//! shielded **send** needs them; receiving and syncing never do, so YEW downloads them on the
//! first shielded send instead of shipping 52 MB in the app.
//!
//! **Integrity is the SHA-256 pin, not the transport.** Each file is streamed to `<name>.part`
//! while hashed; it is kept (renamed into place) only if its length and SHA-256 equal the
//! constants below (the sums `x402-ycash/light/README.md` records, which are those of the
//! upstream Zcash `fetch-params.sh`). A server, CDN or network that substitutes other bytes gets a
//! refusal, never a different circuit. Before a proof the files are hashed again, once per
//! process ([`ensure_verified`]), so a file changed on disk after download is refused too.
//!
//! **Sources.** The base URL is configurable ([`ParamsSource::parse`]): `https://host[:port]/dir/`
//! (rustls over `tokio-rustls`, the Mozilla roots of `webpki-roots`, up to five redirects to
//! another `https` URL), `http://` only to a loopback host (tests), and `file:///dir/` (tests,
//! and a copy already on the device). The HTTP/1.1 client is deliberately small (one `GET`,
//! `Content-Length`, chunked or close-delimited bodies) because the bytes are verified anyway.
//! With no address in Settings, [`DEFAULT_SOURCES`] are tried in order (owner decision
//! 2026-10-04): a Ycash-hosted mirror first as soon as one exists, then the source ycashd's own
//! `zcutil/fetch-params.sh` uses today. The pinned SHA-256s make the host a question of
//! availability, not trust.

//!
//! wasm32 (the browser wallet, yew/web plan W0.3/W0.5): the pins, [`verify_bytes`], [`status`],
//! [`ensure_verified`] and [`ParamsSource`] compile; the download ([`download`] and the HTTP/TLS
//! client below it, tokio + rustls) is native only. The browser's default source is its own
//! origin ([`WEB_DEFAULT_SOURCES`], `/sapling-params/`), since `download.z.cash` sends no CORS
//! header. The browser has no files: [`fetch`] (and
//! [`fetch_with`], with progress; [`cached`] reads the cache alone) looks in
//! the Cache API (`caches.open(CACHE_NAME)`), else fetches each file from the sources in order
//! with the browser's `fetch`, keeps bytes only if they verify against the same pins, and hands
//! them to `Shielded::set_prover_bytes`. A cache entry that no longer verifies is deleted.

use std::fs::{self, File};
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};
use thiserror::Error;
#[cfg(not(target_arch = "wasm32"))]
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::TcpStream;

/// One parameter file and its pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamFile {
    /// The file name, under the parameters directory and the base URL.
    pub name: &'static str,
    /// Its exact length.
    pub bytes: u64,
    /// Its SHA-256, lowercase hex.
    pub sha256: &'static str,
}

/// The Sapling spend parameters.
pub const SPEND: ParamFile = ParamFile {
    name: "sapling-spend.params",
    bytes: 47_958_396,
    sha256: "8e48ffd23abb3a5fd9c5589204f32d9c31285a04b78096ba40a79b75677efc13",
};

/// The Sapling output parameters.
pub const OUTPUT: ParamFile = ParamFile {
    name: "sapling-output.params",
    bytes: 3_592_860,
    sha256: "2f0ebbcbb9bb0bcffe95a397e7eba89c29eb4dde6191c339db88570e3f3fb0e4",
};

/// Both files, in download order.
pub const FILES: [ParamFile; 2] = [SPEND, OUTPUT];

/// Where the files are fetched when Settings names no address (the app, the CLI), tried in
/// order: the base URL ycashd's own parameter fetcher downloads from (`DOWNLOAD_URL`,
/// `ycash/zcutil/fetch-params.sh:20`), then the Ycash developers' own mirror, the release
/// `zcash-params-v1` of ycash-infra (unchanged copies of the same files, the same sums:
/// ycash-infra `bundles/zcash-params/`), tried when the first fails. Every file is checked
/// against [`FILES`]' pinned SHA-256 whatever its source. The browser does not use these
/// (neither sends a CORS header): [`WEB_DEFAULT_SOURCES`].
pub const DEFAULT_SOURCES: &[&str] = &["https://download.z.cash/downloads/", RELEASE_MIRROR];

/// The Ycash developers' mirror of the parameter files: ycash-infra's GitHub release
/// `zcash-params-v1` (the beta2 decision, 2026-11-12).
pub const RELEASE_MIRROR: &str =
    "https://github.com/boyfromcave/ycash-infra/releases/download/zcash-params-v1/";

/// Where the browser wallet fetches the files when Settings names no mirror: its own origin, at
/// [`WEB_PARAMS_PATH`] (the beta2 decision, 2026-11-12, real-stack run WEB-REAL
/// HIGH-2). `download.z.cash` sends no CORS header, so a web page can never read it; the server
/// that hands out the web bundle serves the two files beside it (ycash-infra's web image fetches
/// them at build time against the same SHA-256s). The pins below still decide: a wrong file from
/// the page's own server is refused like any other.
pub const WEB_DEFAULT_SOURCES: &[&str] = &[WEB_PARAMS_PATH];

/// The path, on the web bundle's own origin, under which the two files are served.
pub const WEB_PARAMS_PATH: &str = "/sapling-params/";

/// The sources tried when the caller names none: [`WEB_DEFAULT_SOURCES`] in the browser,
/// [`DEFAULT_SOURCES`] in the app and the CLI.
pub fn default_sources(browser: bool) -> &'static [&'static str] {
    if browser {
        WEB_DEFAULT_SOURCES
    } else {
        DEFAULT_SOURCES
    }
}

/// Total bytes of a download from nothing.
pub const TOTAL_BYTES: u64 = SPEND.bytes + OUTPUT.bytes;

/// The browser's Cache API cache holding the verified files (the replacement for the
/// parameters directory).
pub const CACHE_NAME: &str = "yew-sapling-params-v1";

#[cfg(not(target_arch = "wasm32"))]
/// Redirects followed per file.
const MAX_REDIRECTS: usize = 5;
#[cfg(not(target_arch = "wasm32"))]
/// Bound on a response header block.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Parameter errors.
#[derive(Debug, Error)]
pub enum ParamsError {
    /// The base URL is not usable.
    #[error("parameters source {0}: {1}")]
    Source(String, String),
    /// A local file operation failed.
    #[error("parameters file {0}: {1}")]
    Io(String, std::io::Error),
    /// The transfer failed.
    #[error("downloading {0}: {1}")]
    Transfer(String, String),
    /// The bytes are not the pinned file.
    #[error("{name}: got {got_bytes} bytes with SHA-256 {got_sha256}, expected {bytes} bytes with SHA-256 {sha256}; refused")]
    Mismatch {
        /// The file.
        name: &'static str,
        /// What arrived.
        got_bytes: u64,
        /// Its hash.
        got_sha256: String,
        /// The pinned length.
        bytes: u64,
        /// The pinned hash.
        sha256: &'static str,
    },
    /// A source answered, but not with the pinned file (the browser fetch: the URL and what to
    /// do; [`wrong_file_text`], [`http_refused_text`]).
    #[error("{0}")]
    Refused(String),
    /// The files are not there.
    #[error("the Sapling proving parameters are not downloaded yet ({0})")]
    Missing(String),
    /// A browser download got no answer ([`unreachable_text`]).
    #[error("{0}")]
    Unreachable(String),
    /// A browser download broke off after the source answered.
    #[error("The download was interrupted. Check your connection and try again.")]
    Interrupted,
    /// The user stopped a browser download.
    #[error("The download was cancelled.")]
    Cancelled,
    /// The browser's cache would not open or read the files.
    #[error("This browser did not let the wallet keep the files. Allow site data for this page, then try again.")]
    Storage,
}

impl ParamsError {
    /// The contract's kind of this error (`web/core-wasm`: the label in front of its text).
    pub fn web_kind(&self) -> &'static str {
        match self {
            ParamsError::Transfer(..) | ParamsError::Unreachable(_) | ParamsError::Interrupted => {
                "network"
            }
            ParamsError::Storage | ParamsError::Io(..) => "store",
            _ => "params",
        }
    }
}

/// What [`status`] reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParamsState {
    /// `sapling-spend.params` is present with the pinned length.
    pub spend_present: bool,
    /// `sapling-output.params` is present with the pinned length.
    pub output_present: bool,
    /// Both files are present and were hashed against the pins in this process.
    pub verified: bool,
    /// Bytes still to download.
    pub missing_bytes: u64,
}

impl ParamsState {
    /// Both files are present (with the pinned lengths).
    pub fn present(&self) -> bool {
        self.spend_present && self.output_present
    }
}

/// Directories verified in this process (path → true), so a send hashes the 52 MB once.
fn verified_dirs() -> &'static Mutex<Vec<PathBuf>> {
    static V: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
    V.get_or_init(|| Mutex::new(Vec::new()))
}

fn is_verified(dir: &Path) -> bool {
    verified_dirs()
        .lock()
        .map(|v| v.iter().any(|d| d == dir))
        .unwrap_or(false)
}

fn mark_verified(dir: &Path, yes: bool) {
    if let Ok(mut v) = verified_dirs().lock() {
        v.retain(|d| d != dir);
        if yes {
            v.push(dir.to_path_buf());
        }
    }
}

fn present(dir: &Path, f: &ParamFile) -> bool {
    fs::metadata(dir.join(f.name))
        .map(|m| m.is_file() && m.len() == f.bytes)
        .unwrap_or(false)
}

/// Presence (by length) of both files under `dir`; no hashing.
pub fn status(dir: &Path) -> ParamsState {
    let spend_present = present(dir, &SPEND);
    let output_present = present(dir, &OUTPUT);
    let missing_bytes = (if spend_present { 0 } else { SPEND.bytes })
        + (if output_present { 0 } else { OUTPUT.bytes });
    ParamsState {
        spend_present,
        output_present,
        verified: spend_present && output_present && is_verified(dir),
        missing_bytes,
    }
}

/// SHA-256 and length of a file.
fn hash_file(path: &Path) -> Result<(u64, String), std::io::Error> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        let k = std::io::Read::read(&mut f, &mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((n, crate::keys::hex(&h.finalize())))
}

/// Refuse `data` unless its length and SHA-256 are `f`'s pins.
pub fn verify_bytes(f: &ParamFile, data: &[u8]) -> Result<(), ParamsError> {
    let got_sha256 = crate::keys::hex(&Sha256::digest(data));
    if data.len() as u64 != f.bytes || got_sha256 != f.sha256 {
        return Err(ParamsError::Mismatch {
            name: f.name,
            got_bytes: data.len() as u64,
            got_sha256,
            bytes: f.bytes,
            sha256: f.sha256,
        });
    }
    Ok(())
}

fn check_file(dir: &Path, f: &ParamFile) -> Result<(), ParamsError> {
    let path = dir.join(f.name);
    let (got_bytes, got_sha256) =
        hash_file(&path).map_err(|e| ParamsError::Io(path.display().to_string(), e))?;
    if got_bytes != f.bytes || got_sha256 != f.sha256 {
        return Err(ParamsError::Mismatch {
            name: f.name,
            got_bytes,
            got_sha256,
            bytes: f.bytes,
            sha256: f.sha256,
        });
    }
    Ok(())
}

/// Hash both files against the pins (once per process per directory). The prover is loaded
/// only after this returned `Ok`.
pub fn ensure_verified(dir: &Path) -> Result<(), ParamsError> {
    let s = status(dir);
    if !s.present() {
        return Err(ParamsError::Missing(dir.display().to_string()));
    }
    if s.verified {
        return Ok(());
    }
    let r = FILES.iter().try_for_each(|f| check_file(dir, f));
    mark_verified(dir, r.is_ok());
    r
}

/// Where the files come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamsSource {
    /// `https://host[:port]/base/` (or `http://` to a loopback host).
    Http {
        /// TLS.
        tls: bool,
        /// Host name or address.
        host: String,
        /// Port.
        port: u16,
        /// Path prefix, ending in `/`.
        path: String,
    },
    /// `file:///dir/`.
    File(PathBuf),
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

impl ParamsSource {
    /// Parse a base URL. `http://` is accepted only for a loopback host.
    pub fn parse(url: &str) -> Result<ParamsSource, ParamsError> {
        let url = url.trim();
        let bad = |m: &str| ParamsError::Source(url.to_string(), m.to_string());
        if let Some(rest) = url.strip_prefix("file://") {
            if rest.is_empty() {
                return Err(bad("empty path"));
            }
            return Ok(ParamsSource::File(PathBuf::from(rest)));
        }
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(bad(
                "must be https:// (or file://, or http:// to a loopback host)",
            ));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(bad("bad host"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                (h, p.parse::<u16>().map_err(|_| bad("bad port"))?)
            }
            _ => (authority, if tls { 443 } else { 80 }),
        };
        if !tls && !is_loopback(host) {
            return Err(bad("plain http is allowed only to a loopback host"));
        }
        let mut path = path.to_string();
        if !path.ends_with('/') {
            path.push('/');
        }
        Ok(ParamsSource::Http {
            tls,
            host: host.to_string(),
            port,
            path,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// Download progress: bytes so far of `total` (the files still missing when the call began).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The file being fetched.
    pub file: &'static str,
    /// Bytes received over all files of this call.
    pub done: u64,
    /// Bytes to receive over all files of this call.
    pub total: u64,
}

#[cfg(not(target_arch = "wasm32"))]
/// Fetch every missing or wrong file from `source` into `dir` (created `0700` if absent),
/// verifying each against its pin before it is renamed into place. Files already present and
/// matching are kept. Returns the final [`ParamsState`] (verified).
pub async fn download(
    source: &ParamsSource,
    dir: &Path,
    progress: impl Fn(Progress) + Send + Sync,
) -> Result<ParamsState, ParamsError> {
    fs::create_dir_all(dir).map_err(|e| ParamsError::Io(dir.display().to_string(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let mut todo = Vec::new();
    for f in FILES {
        if present(dir, &f) && check_file(dir, &f).is_ok() {
            continue;
        }
        todo.push(f);
    }
    let total: u64 = todo.iter().map(|f| f.bytes).sum();
    let mut done = 0u64;
    for f in todo {
        let part = dir.join(format!("{}.part", f.name));
        let _ = fs::remove_file(&part);
        let r = fetch_one(source, &f, &part, done, total, &progress).await;
        let (n, sha) = match r {
            Ok(x) => x,
            Err(e) => {
                let _ = fs::remove_file(&part);
                return Err(e);
            }
        };
        if n != f.bytes || sha != f.sha256 {
            let _ = fs::remove_file(&part);
            return Err(ParamsError::Mismatch {
                name: f.name,
                got_bytes: n,
                got_sha256: sha,
                bytes: f.bytes,
                sha256: f.sha256,
            });
        }
        fs::rename(&part, dir.join(f.name))
            .map_err(|e| ParamsError::Io(dir.join(f.name).display().to_string(), e))?;
        done += f.bytes;
    }
    mark_verified(dir, true);
    Ok(status(dir))
}

#[cfg(not(target_arch = "wasm32"))]
/// The sink of one file: the `.part` file and the running hash, bounded by the pinned length.
struct Sink<'a> {
    file: File,
    hash: Sha256,
    n: u64,
    f: &'a ParamFile,
    base: u64,
    total: u64,
    progress: &'a (dyn Fn(Progress) + Send + Sync),
    path: &'a Path,
}

#[cfg(not(target_arch = "wasm32"))]
impl Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> Result<(), ParamsError> {
        if self.n + buf.len() as u64 > self.f.bytes {
            return Err(ParamsError::Transfer(
                self.f.name.into(),
                format!("more than the pinned {} bytes", self.f.bytes),
            ));
        }
        self.file
            .write_all(buf)
            .map_err(|e| ParamsError::Io(self.path.display().to_string(), e))?;
        self.hash.update(buf);
        let before = self.n / (1 << 20);
        self.n += buf.len() as u64;
        if self.n / (1 << 20) != before || self.n == self.f.bytes {
            (self.progress)(Progress {
                file: self.f.name,
                done: self.base + self.n,
                total: self.total,
            });
        }
        Ok(())
    }

    fn finish(self) -> Result<(u64, String), ParamsError> {
        self.file
            .sync_all()
            .map_err(|e| ParamsError::Io(self.path.display().to_string(), e))?;
        Ok((self.n, crate::keys::hex(&self.hash.finalize())))
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn fetch_one(
    source: &ParamsSource,
    f: &ParamFile,
    part: &Path,
    base: u64,
    total: u64,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<(u64, String), ParamsError> {
    let file = File::create(part).map_err(|e| ParamsError::Io(part.display().to_string(), e))?;
    let mut sink = Sink {
        file,
        hash: Sha256::new(),
        n: 0,
        f,
        base,
        total,
        progress,
        path: part,
    };
    match source {
        ParamsSource::File(dir) => {
            let src = dir.join(f.name);
            let mut r =
                File::open(&src).map_err(|e| ParamsError::Io(src.display().to_string(), e))?;
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let k = std::io::Read::read(&mut r, &mut buf)
                    .map_err(|e| ParamsError::Io(src.display().to_string(), e))?;
                if k == 0 {
                    break;
                }
                sink.write(&buf[..k])?;
            }
        }
        ParamsSource::Http {
            tls,
            host,
            port,
            path,
        } => {
            let mut target = ParamsSource::Http {
                tls: *tls,
                host: host.clone(),
                port: *port,
                path: format!("{path}{}", f.name),
            };
            let mut hops = 0;
            loop {
                match http_get(&target, &mut sink).await? {
                    Fetched::Done => break,
                    Fetched::Redirect(location) => {
                        hops += 1;
                        if hops > MAX_REDIRECTS {
                            return Err(ParamsError::Transfer(
                                f.name.into(),
                                "too many redirects".into(),
                            ));
                        }
                        target = redirect_target(&target, &location)
                            .map_err(|m| ParamsError::Transfer(f.name.into(), m))?;
                    }
                }
            }
        }
    }
    sink.finish()
}

#[cfg(not(target_arch = "wasm32"))]
/// Resolve a `Location` against the current target. A redirect may not downgrade TLS.
fn redirect_target(cur: &ParamsSource, location: &str) -> Result<ParamsSource, String> {
    let ParamsSource::Http {
        tls, host, port, ..
    } = cur
    else {
        return Err("redirect from a file source".into());
    };
    if location.starts_with('/') {
        return Ok(ParamsSource::Http {
            tls: *tls,
            host: host.clone(),
            port: *port,
            path: location.to_string(),
        });
    }
    let next = ParamsSource::parse(location).map_err(|e| e.to_string())?;
    match next {
        ParamsSource::Http {
            tls: next_tls,
            host,
            port,
            path,
        } => {
            if *tls && !next_tls {
                return Err(format!("refusing a redirect from https to {location}"));
            }
            // `parse` appended a `/` for a base URL; a redirect names the file itself.
            let path = path.trim_end_matches('/').to_string();
            Ok(ParamsSource::Http {
                tls: next_tls,
                host,
                port,
                path,
            })
        }
        ParamsSource::File(_) => Err(format!("refusing a redirect to {location}")),
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_line(r: &mut BufReader<Box<dyn Io>>, line: &mut Vec<u8>) -> std::io::Result<usize> {
    line.clear();
    r.read_until(b'\n', line).await
}

#[cfg(not(target_arch = "wasm32"))]
enum Fetched {
    Done,
    Redirect(String),
}

#[cfg(not(target_arch = "wasm32"))]
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

#[cfg(not(target_arch = "wasm32"))]
fn tls_config() -> Arc<tokio_rustls::rustls::ClientConfig> {
    static CFG: OnceLock<Arc<tokio_rustls::rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        Arc::new(
            tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

#[cfg(not(target_arch = "wasm32"))]
async fn connect(tls: bool, host: &str, port: u16) -> Result<Box<dyn Io>, String> {
    let tcp = TcpStream::connect((host.trim_matches(|c| c == '[' || c == ']'), port))
        .await
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    if !tls {
        return Ok(Box::new(tcp));
    }
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(
        host.trim_matches(|c| c == '[' || c == ']').to_string(),
    )
    .map_err(|e| format!("server name {host}: {e}"))?;
    let stream = tokio_rustls::TlsConnector::from(tls_config())
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS {host}: {e}"))?;
    Ok(Box::new(stream))
}

#[cfg(not(target_arch = "wasm32"))]
/// One `GET`; the body goes to `sink`. A 3xx with `Location` is returned for the caller.
async fn http_get(target: &ParamsSource, sink: &mut Sink<'_>) -> Result<Fetched, ParamsError> {
    let ParamsSource::Http {
        tls,
        host,
        port,
        path,
    } = target
    else {
        unreachable!("http_get on a file source");
    };
    let name = sink.f.name;
    let terr = |m: String| ParamsError::Transfer(name.into(), m);
    let mut io = connect(*tls, host, *port).await.map_err(terr)?;
    let default_port = if *tls { 443 } else { 80 };
    let host_header = if *port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: yew-core/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        crate::VERSION
    );
    io.write_all(req.as_bytes())
        .await
        .map_err(|e| terr(e.to_string()))?;
    io.flush().await.map_err(|e| terr(e.to_string()))?;
    let mut r = BufReader::new(io);

    // Status line and headers.
    let mut header_bytes = 0usize;
    let mut line = Vec::new();
    let n = read_line(&mut r, &mut line)
        .await
        .map_err(|e| terr(e.to_string()))?;
    header_bytes += n;
    let status_line = String::from_utf8_lossy(&line).trim().to_string();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| terr(format!("bad status line {status_line:?}")))?;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut location = None;
    loop {
        let n = read_line(&mut r, &mut line)
            .await
            .map_err(|e| terr(e.to_string()))?;
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(terr("response headers too large".into()));
        }
        if n == 0 {
            return Err(terr("connection closed in the headers".into()));
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            break;
        }
        if let Some((k, v)) = text.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "content-length" => content_length = v.parse().ok(),
                "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
                "location" => location = Some(v.to_string()),
                _ => {}
            }
        }
    }
    if (300..400).contains(&code) {
        return location
            .map(Fetched::Redirect)
            .ok_or_else(|| terr(format!("HTTP {code} without Location")));
    }
    if code != 200 {
        return Err(terr(format!("HTTP {code} for {path}")));
    }

    let mut buf = vec![0u8; 1 << 16];
    if chunked {
        loop {
            let n = read_line(&mut r, &mut line)
                .await
                .map_err(|e| terr(e.to_string()))?;
            if n == 0 {
                return Err(terr("connection closed in a chunk header".into()));
            }
            let text = String::from_utf8_lossy(&line);
            let size_hex = text
                .trim()
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let mut left = u64::from_str_radix(&size_hex, 16)
                .map_err(|_| terr(format!("bad chunk size {size_hex:?}")))?;
            if left == 0 {
                break;
            }
            while left > 0 {
                let want = (left as usize).min(buf.len());
                r.read_exact(&mut buf[..want])
                    .await
                    .map_err(|e| terr(e.to_string()))?;
                sink.write(&buf[..want])?;
                left -= want as u64;
            }
            // The CRLF after the chunk data.
            read_line(&mut r, &mut line)
                .await
                .map_err(|e| terr(e.to_string()))?;
        }
    } else if let Some(len) = content_length {
        if len != sink.f.bytes {
            return Err(terr(format!(
                "Content-Length {len}, the pinned file is {} bytes",
                sink.f.bytes
            )));
        }
        let mut left = len;
        while left > 0 {
            let want = (left as usize).min(buf.len());
            let k = r
                .read(&mut buf[..want])
                .await
                .map_err(|e| terr(e.to_string()))?;
            if k == 0 {
                return Err(terr(format!("connection closed {left} bytes early")));
            }
            sink.write(&buf[..k])?;
            left -= k as u64;
        }
    } else {
        loop {
            let k = r.read(&mut buf).await.map_err(|e| terr(e.to_string()))?;
            if k == 0 {
                break;
            }
            sink.write(&buf[..k])?;
        }
    }
    Ok(Fetched::Done)
}

/// The browser fetch (translated from `web/spike-prover`): both files as verified bytes, the
/// Cache API copy when there is one, else the first of `sources` (base URLs ending in `/`;
/// [`WEB_DEFAULT_SOURCES`] when empty, and only then) that serves bytes matching the pin, which
/// is then cached. Runs in the worker the core lives in (the Cache API is available there).
#[cfg(target_arch = "wasm32")]
pub async fn fetch(sources: &[&str]) -> Result<(Vec<u8>, Vec<u8>), ParamsError> {
    fetch_with(sources, |_, _, _| {}).await
}

/// [`fetch`] reporting progress (W1a): `progress(name, done, total)` before and after each
/// file and with each further MiB of it, `done` counting the bytes of both files so far and
/// `total` = [`TOTAL_BYTES`]. It ends with [`ParamsError::Interrupted`] when a server sends
/// nothing for [`STALL_SECONDS`] or both files take longer than [`LIMIT_SECONDS`], and with
/// [`ParamsError::Cancelled`] on [`cancel_fetch`].
#[cfg(target_arch = "wasm32")]
pub async fn fetch_with(
    sources: &[&str],
    progress: impl FnMut(&'static str, u64, u64),
) -> Result<(Vec<u8>, Vec<u8>), ParamsError> {
    web::reset();
    let _limit = web::stop_after(LIMIT_SECONDS, browser::Failure::TooLong)
        .map_err(|_| ParamsError::Interrupted)?;
    let files = browser::fetch_files(&web::open_cache().await?, &FILES, sources, progress).await;
    web::reset();
    files
}

/// Stop the browser download in progress, if any.
#[cfg(target_arch = "wasm32")]
pub fn cancel_fetch() {
    web::stop(browser::Failure::Cancelled);
}

/// The verified copies the Cache API holds, both files or `None` (no network; W1a's
/// `params_status` and the confirm path's reload after a page reload). An entry that no longer
/// verifies is deleted, as in [`fetch`].
#[cfg(target_arch = "wasm32")]
pub async fn cached() -> Result<Option<(Vec<u8>, Vec<u8>)>, ParamsError> {
    let cache = web::open_cache().await?;
    let Some(spend) = browser::cached_file(&cache, &SPEND).await? else {
        return Ok(None);
    };
    let Some(output) = browser::cached_file(&cache, &OUTPUT).await? else {
        return Ok(None);
    };
    Ok(Some((spend, output)))
}

/// A browser download ends when its server has sent nothing for this many seconds.
pub const STALL_SECONDS: u32 = 30;
/// And when both files are not here after this many seconds: a server that sends a byte now and
/// then would hold the core, which answers one call at a time.
pub const LIMIT_SECONDS: u32 = 3600;

/// Whether `url` is on the page's own server (a path without a scheme, as
/// [`WEB_DEFAULT_SOURCES`]) and not a mirror named in Settings.
fn own_site(url: &str) -> bool {
    url.starts_with('/') && !url.starts_with("//")
}

/// The host (and port) of a mirror's URL, the only part of it a message shows: never a user or
/// password part, a path or a query.
fn shown_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest
        .trim_start_matches('/')
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or("");
    authority.rsplit('@').next().unwrap_or("")
}

/// Who serves `url`, at the start of a sentence.
fn served_by(url: &str) -> String {
    if own_site(url) {
        "This wallet's server".into()
    } else {
        format!("The mirror {}", shown_host(url))
    }
}

/// What to do about a file the source does not have or has wrong. A hosted build has no Source
/// field: the web shell cuts `, or enter a mirror …` there (`hostedParamsText`, plain.ts).
fn other_source(url: &str) -> &'static str {
    if own_site(url) {
        "Ask the wallet's operator, or enter a mirror under Source, in Settings."
    } else {
        "Check the mirror under Source, in Settings."
    }
}

/// What a browser says when its `fetch` of `url` gets no answer at all: most often the user is
/// offline. The browser's own reason is not passed on. Only a mirror's text names Settings, and
/// the things that make a browser refuse a mirror that is up. The policy is the one sent with the
/// worker's script: the page's `<meta>` policy does not govern a worker.
pub fn unreachable_text(url: &str) -> String {
    if own_site(url) {
        return "Could not reach this wallet's site. Check your connection and try again.".into();
    }
    format!(
        "Could not reach {}. Check your connection and try again. If it keeps failing, check the mirror under Source, in Settings: it must let web pages download from it (CORS) and send the files itself, not redirect to another address, and a security policy this wallet's server sends with its worker script must allow it.",
        shown_host(url)
    )
}

/// What a browser says when a source answers with an HTTP error: a missing file on the page's
/// own server (the operator has not deployed the files) reads differently from a mirror's.
pub fn http_refused_text(url: &str, status: u16) -> String {
    let what = if status == 404 {
        "does not provide the private sending files"
    } else {
        "answered with an error"
    };
    format!(
        "{} {what} (HTTP {status}). A private payment needs these two files (52 MB, downloaded once). {}",
        served_by(url),
        other_source(url)
    )
}

/// What a browser says when a source answers with bytes that are not the pinned file (a web
/// server's fallback page, a truncated or altered copy): the size, or the start of the
/// fingerprint, it got against the pin. The bytes are never used.
pub fn wrong_file_text(url: &str, f: &ParamFile, got_bytes: u64, got_sha256: &str) -> String {
    let why = if got_bytes > f.bytes {
        format!("more than its {} bytes", f.bytes)
    } else if got_bytes < f.bytes {
        format!("{got_bytes} bytes instead of {}", f.bytes)
    } else {
        format!(
            "fingerprint {}… instead of {}…",
            got_sha256.get(..8).unwrap_or(got_sha256),
            &f.sha256[..8]
        )
    };
    format!(
        "{} sent a wrong file for {} ({why}). That file was not kept. {}",
        served_by(url),
        f.name,
        other_source(url)
    )
}

/// The browser download's rules, apart from the browser itself ([`web`]) so that native tests
/// run them: which source is asked, what an answer means, what is kept.
#[cfg(any(test, target_arch = "wasm32"))]
mod browser {
    use super::*;

    /// Why the browser gave no (more) bytes. It has no room for the browser's own error, so
    /// none can reach a message.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Failure {
        /// No answer to the request, or the transfer broke.
        Broken,
        /// Nothing came for [`STALL_SECONDS`].
        Stalled,
        /// The whole download took longer than [`LIMIT_SECONDS`].
        TooLong,
        /// The user cancelled.
        Cancelled,
    }

    /// What the rules need of a browser.
    pub trait Browser {
        /// A response whose body is still to be read.
        type Body;
        /// `GET url`: the HTTP status and the body.
        async fn get(&self, url: &str) -> Result<(u16, Self::Body), Failure>;
        /// The next bytes of a body, `None` at its end.
        async fn chunk(&self, body: &mut Self::Body) -> Result<Option<Vec<u8>>, Failure>;
        /// The kept copy of the file `name`, unverified.
        async fn kept(&self, name: &str) -> Result<Option<Vec<u8>>, ParamsError>;
        /// Keep a verified file. A browser that refuses costs another download, not this one.
        async fn keep(&self, name: &str, data: &[u8]);
        /// Drop the kept copy of the file `name`.
        async fn drop_kept(&self, name: &str);
    }

    /// Both `files` as verified bytes ([`fetch_with`]).
    pub async fn fetch_files<B: Browser>(
        b: &B,
        files: &[ParamFile; 2],
        sources: &[&str],
        mut progress: impl FnMut(&'static str, u64, u64),
    ) -> Result<(Vec<u8>, Vec<u8>), ParamsError> {
        // a mirror is asked alone: the default is no fallback for it
        let sources = if sources.is_empty() {
            default_sources(true)
        } else {
            sources
        };
        let [first, second] = files;
        let total = first.bytes + second.bytes;
        progress(first.name, 0, total);
        let a = fetch_file(b, first, sources, |n| progress(first.name, n, total)).await?;
        progress(second.name, first.bytes, total);
        let z = fetch_file(b, second, sources, |n| {
            progress(second.name, first.bytes + n, total)
        })
        .await?;
        progress(second.name, total, total);
        Ok((a, z))
    }

    /// The kept copy of `f` when it verifies against the pin; one that no longer matches is
    /// dropped, not used.
    pub async fn cached_file<B: Browser>(
        b: &B,
        f: &ParamFile,
    ) -> Result<Option<Vec<u8>>, ParamsError> {
        let Some(data) = b.kept(f.name).await? else {
            return Ok(None);
        };
        if verify_bytes(f, &data).is_ok() {
            return Ok(Some(data));
        }
        b.drop_kept(f.name).await;
        Ok(None)
    }

    async fn fetch_file<B: Browser>(
        b: &B,
        f: &ParamFile,
        sources: &[&str],
        mut progress: impl FnMut(u64),
    ) -> Result<Vec<u8>, ParamsError> {
        if let Some(data) = cached_file(b, f).await? {
            return Ok(data);
        }
        let mut last = ParamsError::Transfer(f.name.into(), "no source".into());
        for base in sources {
            match from_source(b, f, &format!("{base}{}", f.name), &mut progress).await {
                Ok(data) => {
                    b.keep(f.name, &data).await;
                    return Ok(data);
                }
                Err(ParamsError::Cancelled) => return Err(ParamsError::Cancelled),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// `f` from `url`: a 2xx answer whose bytes are the pinned file, or why not.
    async fn from_source<B: Browser>(
        b: &B,
        f: &ParamFile,
        url: &str,
        progress: &mut impl FnMut(u64),
    ) -> Result<Vec<u8>, ParamsError> {
        let (status, mut body) = b.get(url).await.map_err(|e| match e {
            Failure::Broken => ParamsError::Unreachable(unreachable_text(url)),
            Failure::Stalled | Failure::TooLong => ParamsError::Interrupted,
            Failure::Cancelled => ParamsError::Cancelled,
        })?;
        if !(200..300).contains(&status) {
            return Err(ParamsError::Refused(http_refused_text(url, status)));
        }
        let mut data: Vec<u8> = Vec::new();
        while let Some(chunk) = b.chunk(&mut body).await.map_err(|e| match e {
            Failure::Broken | Failure::Stalled | Failure::TooLong => ParamsError::Interrupted,
            Failure::Cancelled => ParamsError::Cancelled,
        })? {
            let (before, now) = (data.len() as u64, (data.len() + chunk.len()) as u64);
            if now > f.bytes {
                return Err(ParamsError::Refused(wrong_file_text(url, f, now, "")));
            }
            if data.is_empty() {
                data.reserve_exact(f.bytes as usize);
            }
            data.extend_from_slice(&chunk);
            if now >> 20 != before >> 20 {
                progress(now);
            }
        }
        match verify_bytes(f, &data) {
            Ok(()) => Ok(data),
            Err(ParamsError::Mismatch {
                got_bytes,
                got_sha256,
                ..
            }) => Err(ParamsError::Refused(wrong_file_text(
                url,
                f,
                got_bytes,
                &got_sha256,
            ))),
            Err(e) => Err(e),
        }
    }
}

/// The browser behind [`browser::Browser`]: `fetch` and the Cache API of the core's worker. A
/// browser error value is dropped here.
#[cfg(target_arch = "wasm32")]
mod web {
    use super::browser::{Browser, Failure};
    use super::{ParamsError, CACHE_NAME, STALL_SECONDS};
    use std::cell::{Cell, RefCell};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    thread_local! {
        /// The request in progress, and why it was stopped (one download at a time: the core
        /// answers one call at a time).
        static REQUEST: RefCell<Option<web_sys::AbortController>> = const { RefCell::new(None) };
        static STOPPED: Cell<Option<Failure>> = const { Cell::new(None) };
    }

    /// Before and after a download: no request runs on (a refused body is not read to its end),
    /// and how the last one ended is forgotten.
    pub fn reset() {
        hold(None);
        STOPPED.set(None);
    }

    /// `next` is the request in progress; the one before it ends.
    fn hold(next: Option<web_sys::AbortController>) {
        if let Some(ctl) = REQUEST.replace(next) {
            ctl.abort();
        }
    }

    /// End the request in progress; a further one does not start.
    pub fn stop(why: Failure) {
        STOPPED.set(Some(why));
        REQUEST.with_borrow(|r| {
            if let Some(ctl) = r {
                ctl.abort();
            }
        });
    }

    fn scope() -> web_sys::WorkerGlobalScope {
        js_sys::global().unchecked_into()
    }

    /// A running time limit; it ends when this is dropped.
    pub struct Timer(i32, #[allow(dead_code)] Closure<dyn FnMut()>);

    impl Drop for Timer {
        fn drop(&mut self) {
            scope().clear_timeout_with_handle(self.0);
        }
    }

    /// [`stop`] the download after `seconds`.
    pub fn stop_after(seconds: u32, why: Failure) -> Result<Timer, Failure> {
        let f = Closure::once(move || stop(why));
        let id = scope()
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                f.as_ref().unchecked_ref(),
                seconds as i32 * 1000,
            )
            .map_err(|_| Failure::Broken)?;
        Ok(Timer(id, f))
    }

    /// `pending`, given up when nothing came of it for [`STALL_SECONDS`].
    async fn unless_stalled(pending: js_sys::Promise) -> Result<JsValue, Failure> {
        let _limit = stop_after(STALL_SECONDS, Failure::Stalled)?;
        let r = JsFuture::from(pending).await;
        r.map_err(|_| STOPPED.get().unwrap_or(Failure::Broken))
    }

    /// The Cache API cache holding the verified files.
    pub async fn open_cache() -> Result<web_sys::Cache, ParamsError> {
        let caches = scope().caches().map_err(|_| ParamsError::Storage)?;
        Ok(JsFuture::from(caches.open(CACHE_NAME))
            .await
            .map_err(|_| ParamsError::Storage)?
            .unchecked_into())
    }

    fn key(name: &str) -> String {
        format!("/{name}")
    }

    impl Browser for web_sys::Cache {
        type Body = Option<web_sys::ReadableStreamDefaultReader>;

        async fn get(&self, url: &str) -> Result<(u16, Self::Body), Failure> {
            let ctl = web_sys::AbortController::new().map_err(|_| Failure::Broken)?;
            let init = web_sys::RequestInit::new();
            init.set_signal(Some(&ctl.signal()));
            // the address the user sees is the one that serves the file
            init.set_redirect(web_sys::RequestRedirect::Error);
            hold(Some(ctl));
            // stopped between two requests; a source that stalled does not stop the next one
            match STOPPED.get() {
                Some(why @ (Failure::Cancelled | Failure::TooLong)) => return Err(why),
                _ => STOPPED.set(None),
            }
            let resp: web_sys::Response =
                unless_stalled(scope().fetch_with_str_and_init(url, &init))
                    .await?
                    .unchecked_into();
            let body = match resp.body() {
                Some(stream) => Some(
                    web_sys::ReadableStreamDefaultReader::new(&stream)
                        .map_err(|_| Failure::Broken)?,
                ),
                None => None,
            };
            Ok((resp.status(), body))
        }

        async fn chunk(&self, body: &mut Self::Body) -> Result<Option<Vec<u8>>, Failure> {
            let Some(reader) = body else { return Ok(None) };
            let r = unless_stalled(reader.read()).await?;
            let part = |k: &str| js_sys::Reflect::get(&r, &k.into()).map_err(|_| Failure::Broken);
            if part("done")?.is_truthy() {
                return Ok(None);
            }
            Ok(Some(js_sys::Uint8Array::new(&part("value")?).to_vec()))
        }

        async fn kept(&self, name: &str) -> Result<Option<Vec<u8>>, ParamsError> {
            let storage = |_| ParamsError::Storage;
            let hit = JsFuture::from(self.match_with_str(&key(name)))
                .await
                .map_err(storage)?;
            if hit.is_undefined() {
                return Ok(None);
            }
            let resp: web_sys::Response = hit.unchecked_into();
            let buf = JsFuture::from(resp.array_buffer().map_err(storage)?)
                .await
                .map_err(storage)?;
            Ok(Some(js_sys::Uint8Array::new(&buf).to_vec()))
        }

        async fn keep(&self, name: &str, data: &[u8]) {
            let body = js_sys::Uint8Array::from(data);
            if let Ok(copy) = web_sys::Response::new_with_opt_buffer_source(Some(&body)) {
                let _ = JsFuture::from(self.put_with_str(&key(name), &copy)).await;
            }
        }

        async fn drop_kept(&self, name: &str) {
            let _ = JsFuture::from(self.delete_with_str(&key(name))).await;
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yew-params-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const OWN: &str = "/sapling-params/sapling-spend.params";
    const MIRROR: &str = "https://alice:s3cretpw@m.example:8443/p?t=k/sapling-spend.params";

    #[test]
    fn no_answer_reads_as_a_sentence() {
        assert_eq!(
            unreachable_text(OWN),
            "Could not reach this wallet's site. Check your connection and try again."
        );
        // only a mirror in use is a reason to name Settings and what a mirror needs
        let t = unreachable_text(MIRROR);
        assert!(t.starts_with(
            "Could not reach m.example:8443. Check your connection and try again. If it keeps failing, check the mirror under Source, in Settings"
        ));
        assert!(t.contains("not redirect to another address"));
        // the policy that counts is the worker script's, not the page's
        assert!(t.ends_with(
            "a security policy this wallet's server sends with its worker script must allow it."
        ));
    }

    #[test]
    fn no_text_shows_a_password_or_a_whole_fingerprint() {
        for t in [
            unreachable_text(MIRROR),
            http_refused_text(MIRROR, 404),
            http_refused_text(MIRROR, 500),
            wrong_file_text(MIRROR, &SPEND, 5, "ab"),
            wrong_file_text(MIRROR, &SPEND, SPEND.bytes, OUTPUT.sha256),
            wrong_file_text(MIRROR, &SPEND, SPEND.bytes + 1, ""),
        ] {
            assert!(t.contains("m.example:8443"), "{t}");
            for secret in ["alice", "s3cretpw", "t=k", SPEND.sha256, OUTPUT.sha256] {
                assert!(!t.contains(secret), "{t}");
            }
        }
        for (url, host) in [
            ("http://a:b@c@host/", "host"),
            ("https://host", "host"),
            ("https://host?u=x@y", "host"),
            ("//host/p/", "host"),
        ] {
            assert_eq!(shown_host(url), host, "{url}");
        }
    }

    #[test]
    fn a_stopped_browser_download_reads_as_a_sentence() {
        assert_eq!(
            ParamsError::Interrupted.to_string(),
            "The download was interrupted. Check your connection and try again."
        );
        assert_eq!(
            ParamsError::Cancelled.to_string(),
            "The download was cancelled."
        );
        assert!(ParamsError::Storage
            .to_string()
            .ends_with("then try again."));
    }

    #[test]
    fn the_contract_kinds_of_the_errors() {
        assert_eq!(ParamsError::Storage.web_kind(), "store");
        assert_eq!(ParamsError::Interrupted.web_kind(), "network");
        assert_eq!(
            ParamsError::Unreachable(String::new()).web_kind(),
            "network"
        );
        assert_eq!(ParamsError::Refused(String::new()).web_kind(), "params");
        assert_eq!(ParamsError::Cancelled.web_kind(), "params");
    }

    /// A browser whose answers the test writes: it records what is asked and what is kept.
    #[derive(Default)]
    struct FakeBrowser {
        answers: Vec<(String, Answer)>,
        asked: Mutex<Vec<String>>,
        kept: Mutex<Vec<(String, Vec<u8>)>>,
        storage_fails: bool,
    }
    #[derive(Clone)]
    enum Answer {
        /// No answer at all.
        No(browser::Failure),
        /// A status, the chunks of the body, and how it ends.
        Http(u16, Vec<Vec<u8>>, Option<browser::Failure>),
    }

    impl browser::Browser for FakeBrowser {
        type Body = (std::vec::IntoIter<Vec<u8>>, Option<browser::Failure>);
        async fn get(&self, url: &str) -> Result<(u16, Self::Body), browser::Failure> {
            self.asked.lock().unwrap().push(url.into());
            match self.answers.iter().find(|(u, _)| u == url) {
                Some((_, Answer::Http(status, chunks, end))) => {
                    Ok((*status, (chunks.clone().into_iter(), *end)))
                }
                Some((_, Answer::No(why))) => Err(*why),
                None => Err(browser::Failure::Broken),
            }
        }
        async fn chunk(&self, body: &mut Self::Body) -> Result<Option<Vec<u8>>, browser::Failure> {
            match (body.0.next(), body.1) {
                (None, Some(why)) => Err(why),
                (next, _) => Ok(next),
            }
        }
        async fn kept(&self, name: &str) -> Result<Option<Vec<u8>>, ParamsError> {
            if self.storage_fails {
                return Err(ParamsError::Storage);
            }
            let kept = self.kept.lock().unwrap();
            Ok(kept.iter().find(|k| k.0 == name).map(|k| k.1.clone()))
        }
        async fn keep(&self, name: &str, data: &[u8]) {
            self.kept.lock().unwrap().push((name.into(), data.into()));
        }
        async fn drop_kept(&self, name: &str) {
            self.kept.lock().unwrap().retain(|k| k.0 != name);
        }
    }

    const M: &str = "https://m.example/p/";
    /// Two small files with pins of their own: 3 MiB of `a`, and `bcd`.
    fn small_files() -> ([ParamFile; 2], Vec<u8>, Vec<u8>) {
        let (a, z) = (vec![b'a'; 3 << 20], b"bcd".to_vec());
        let pin = |name, data: &[u8]| ParamFile {
            name,
            bytes: data.len() as u64,
            sha256: Box::leak(crate::keys::hex(&Sha256::digest(data)).into_boxed_str()),
        };
        ([pin("one", &a), pin("two", &z)], a, z)
    }
    fn serves(status: u16, body: &[u8]) -> Answer {
        let chunks = body.chunks(1 << 19).map(<[u8]>::to_vec).collect();
        Answer::Http(status, chunks, None)
    }
    type Got = Result<(Vec<u8>, Vec<u8>), ParamsError>;
    /// The download of [`small_files`] from `sources`, with its progress.
    fn run(b: &FakeBrowser, sources: &[&str]) -> (Got, Vec<(&'static str, u64, u64)>) {
        let mut seen = Vec::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let r = rt.block_on(browser::fetch_files(
            b,
            &small_files().0,
            sources,
            |n, d, t| seen.push((n, d, t)),
        ));
        (r, seen)
    }
    /// The download from the mirror [`M`] whose first file answers `answer`: the error's text.
    fn refused(answer: Answer) -> (String, FakeBrowser) {
        let b = FakeBrowser {
            answers: vec![(format!("{M}one"), answer)],
            ..Default::default()
        };
        let e = run(&b, &[M]).0.unwrap_err().to_string();
        assert!(b.kept.lock().unwrap().is_empty(), "kept after: {e}");
        (e, b)
    }

    #[test]
    fn the_browser_download_keeps_verified_files_and_reports_progress() {
        let (_, a, z) = small_files();
        let b = FakeBrowser {
            answers: vec![
                (format!("{M}one"), serves(200, &a)),
                (format!("{M}two"), serves(200, &z)),
            ],
            ..Default::default()
        };
        let (r, seen) = run(&b, &[M]);
        assert_eq!(r.unwrap(), (a.clone(), z.clone()));
        let (mib, total) = (1 << 20, (3 << 20) + 3);
        assert_eq!(
            seen,
            [
                ("one", 0, total),
                ("one", mib, total),
                ("one", 2 * mib, total),
                ("one", 3 * mib, total),
                ("two", 3 * mib, total),
                ("two", total, total)
            ]
        );
        assert_eq!(b.asked.lock().unwrap().len(), 2);
        // kept: the next download asks nobody; a kept copy that no longer verifies is fetched again
        assert!(run(&b, &[M]).0.is_ok());
        assert_eq!(b.asked.lock().unwrap().len(), 2);
        b.kept.lock().unwrap()[1].1[0] ^= 1;
        assert_eq!(run(&b, &[M]).0.unwrap(), (a, z));
        assert_eq!(b.asked.lock().unwrap()[2..], [format!("{M}two")]);
    }

    #[test]
    fn a_kept_copy_that_no_longer_verifies_is_dropped_at_once() {
        let (_, _, z) = small_files();
        let b = FakeBrowser {
            kept: Mutex::new(vec![("one".into(), b"altered".to_vec()), ("two".into(), z)]),
            ..Default::default()
        };
        // no source answers: the bad copy is gone all the same, the good one stays
        assert!(run(&b, &[M]).0.is_err());
        let kept = b.kept.lock().unwrap();
        assert_eq!(kept.iter().map(|k| &k.0).collect::<Vec<_>>(), ["two"]);
    }

    #[test]
    fn the_whole_fingerprint_is_compared() {
        let ([f, _], a, _) = small_files();
        assert!(verify_bytes(&f, &a).is_ok());
        for at in [0, 8, 32, 63] {
            let mut pin = f.sha256.to_string();
            let other = if &pin[at..=at] == "0" { "1" } else { "0" };
            pin.replace_range(at..=at, other);
            let pinned = ParamFile {
                name: f.name,
                bytes: f.bytes,
                sha256: Box::leak(pin.into_boxed_str()),
            };
            assert!(verify_bytes(&pinned, &a).is_err(), "character {at}");
        }
    }

    #[test]
    fn a_mirror_is_asked_alone_and_the_default_only_without_one() {
        let (_, a, z) = small_files();
        let own = |name| format!("{WEB_PARAMS_PATH}{name}");
        let b = FakeBrowser {
            answers: vec![
                (own("one"), serves(200, &a)),
                (own("two"), serves(200, &z)),
                (format!("{M}one"), serves(200, &a)),
            ],
            ..Default::default()
        };
        // the mirror has the first file only: the second is not taken from the page's own site
        assert!(matches!(run(&b, &[M]).0, Err(ParamsError::Unreachable(_))));
        assert_eq!(
            *b.asked.lock().unwrap(),
            [format!("{M}one"), format!("{M}two")]
        );
        assert!(run(&b, &[]).0.is_ok());
        assert_eq!(b.asked.lock().unwrap()[2..], [own("two")]);
    }

    #[test]
    fn bytes_that_are_not_the_pinned_file_are_refused_and_not_kept() {
        let (_, a, _) = small_files();
        let mut altered = a.clone();
        altered[7] ^= 1;
        let (t, b) = refused(serves(200, &altered));
        assert!(t.contains("sent a wrong file for one (fingerprint "), "{t}");
        assert_eq!(*b.asked.lock().unwrap(), [format!("{M}one")]);
        let (t, _) = refused(serves(200, b"<!doctype html>"));
        assert!(t.contains("(15 bytes instead of 3145728)"), "{t}");
        // one byte too many ends it: what comes after (here, a broken transfer) is not read
        let long = Answer::Http(200, vec![a, vec![b'x']], Some(browser::Failure::Broken));
        let (t, _) = refused(long);
        assert!(t.contains("(more than its 3145728 bytes)"), "{t}");
        let (t, _) = refused(Answer::Http(200, vec![], None));
        assert!(t.contains("(0 bytes instead of"), "{t}");
    }

    #[test]
    fn an_http_error_is_told_by_its_status_even_with_the_right_bytes() {
        let (_, a, _) = small_files();
        let (t, _) = refused(serves(404, &a));
        assert!(
            t.starts_with(
                "The mirror m.example does not provide the private sending files (HTTP 404)."
            ),
            "{t}"
        );
        for status in [304, 403, 500, 503] {
            let (t, _) = refused(serves(status, &a));
            assert!(
                t.contains(&format!("answered with an error (HTTP {status})")),
                "{t}"
            );
        }
    }

    #[test]
    fn a_download_that_stops_says_how() {
        use browser::Failure::{Broken, Cancelled, Stalled, TooLong};
        let part = || vec![vec![b'a'; 10]];
        let interrupted = ParamsError::Interrupted.to_string();
        let cancelled = ParamsError::Cancelled.to_string();
        for (answer, text) in [
            (
                Answer::No(Broken),
                unreachable_text("https://m.example/p/one"),
            ),
            (Answer::No(Stalled), interrupted.clone()),
            (Answer::No(TooLong), interrupted.clone()),
            (
                Answer::Http(200, part(), Some(TooLong)),
                interrupted.clone(),
            ),
            (Answer::No(Cancelled), cancelled.clone()),
            (Answer::Http(200, part(), Some(Broken)), interrupted.clone()),
            (Answer::Http(200, part(), Some(Stalled)), interrupted),
            (Answer::Http(200, part(), Some(Cancelled)), cancelled),
        ] {
            assert_eq!(refused(answer).0, text);
        }
        let b = FakeBrowser {
            storage_fails: true,
            ..Default::default()
        };
        assert!(matches!(run(&b, &[M]).0, Err(ParamsError::Storage)));
        assert!(b.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn a_cancel_asks_no_further_source() {
        let b = FakeBrowser {
            answers: vec![(format!("{M}one"), Answer::No(browser::Failure::Cancelled))],
            ..Default::default()
        };
        let r = run(&b, &[M, "https://n.example/"]).0;
        assert!(matches!(r, Err(ParamsError::Cancelled)));
        assert_eq!(b.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_browser_default_is_its_own_origin() {
        // WEB-REAL HIGH-2: download.z.cash sends no CORS header, so a browser with default
        // settings must fetch from the page's own server; the app keeps download.z.cash.
        assert_eq!(default_sources(true), &["/sapling-params/"]);
        assert!(default_sources(true)
            .iter()
            .all(|s| s.starts_with('/') && !s.starts_with("//") && s.ends_with('/')));
        assert!(!default_sources(true).iter().any(|s| s.contains("z.cash")));
        assert_eq!(default_sources(false), DEFAULT_SOURCES);
        assert_eq!(DEFAULT_SOURCES[0], "https://download.z.cash/downloads/");
        // the release mirror is the app's fallback, and parses as an https source
        assert_eq!(DEFAULT_SOURCES[1], RELEASE_MIRROR);
        assert!(matches!(
            ParamsSource::parse(RELEASE_MIRROR).unwrap(),
            ParamsSource::Http { tls: true, port: 443, ref host, ref path }
                if host == "github.com" && path == "/boyfromcave/ycash-infra/releases/download/zcash-params-v1/"
        ));
    }

    #[test]
    fn a_missing_or_wrong_file_reads_as_a_sentence() {
        assert_eq!(
            http_refused_text(OWN, 404),
            "This wallet's server does not provide the private sending files (HTTP 404). A private payment needs these two files (52 MB, downloaded once). Ask the wallet's operator, or enter a mirror under Source, in Settings."
        );
        assert!(http_refused_text(OWN, 503)
            .starts_with("This wallet's server answered with an error (HTTP 503)."));
        assert!(
            http_refused_text(MIRROR, 503).ends_with("Check the mirror under Source, in Settings.")
        );
        // A server's HTML fallback page instead of the file: the size says so. Only this file was
        // not kept: the other one may be, verified.
        assert_eq!(
            wrong_file_text(OWN, &SPEND, 833, "ab"),
            "This wallet's server sent a wrong file for sapling-spend.params (833 bytes instead of 47958396). That file was not kept. Ask the wallet's operator, or enter a mirror under Source, in Settings."
        );
        let t = wrong_file_text(MIRROR, &OUTPUT, OUTPUT.bytes, SPEND.sha256);
        assert!(
            t.contains("(fingerprint 8e48ffd2… instead of 2f0ebbcb…)"),
            "{t}"
        );
        // verify_bytes still refuses both: the hash check is mandatory whatever the source.
        assert!(verify_bytes(&OUTPUT, &vec![0u8; OUTPUT.bytes as usize]).is_err());
        assert!(verify_bytes(&OUTPUT, b"<!doctype html>").is_err());
    }

    #[test]
    fn sources_parse_and_refuse() {
        assert_eq!(
            ParamsSource::parse("https://params.example.org/sapling").unwrap(),
            ParamsSource::Http {
                tls: true,
                host: "params.example.org".into(),
                port: 443,
                path: "/sapling/".into()
            }
        );
        assert_eq!(
            ParamsSource::parse("http://127.0.0.1:8123/").unwrap(),
            ParamsSource::Http {
                tls: false,
                host: "127.0.0.1".into(),
                port: 8123,
                path: "/".into()
            }
        );
        assert!(ParamsSource::parse("http://params.example.org/").is_err());
        assert!(ParamsSource::parse("ftp://x/").is_err());
        assert!(ParamsSource::parse("https://user@host/").is_err());
        assert_eq!(
            ParamsSource::parse("file:///tmp/p").unwrap(),
            ParamsSource::File(PathBuf::from("/tmp/p"))
        );
        // Redirects: relative paths stay on the host, https never downgrades.
        let cur = ParamsSource::parse("https://a.example/x/").unwrap();
        assert_eq!(
            redirect_target(&cur, "/y/sapling-spend.params").unwrap(),
            ParamsSource::Http {
                tls: true,
                host: "a.example".into(),
                port: 443,
                path: "/y/sapling-spend.params".into()
            }
        );
        assert!(redirect_target(&cur, "http://127.0.0.1/z").is_err());
        assert!(redirect_target(&cur, "file:///etc/passwd").is_err());
    }

    #[test]
    fn wrong_bytes_are_refused_and_nothing_is_kept() {
        let src = tmp("src-bad");
        fs::write(src.join(SPEND.name), b"not the parameters").unwrap();
        fs::write(src.join(OUTPUT.name), b"nor these").unwrap();
        let dst = tmp("dst-bad");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let e = rt
            .block_on(download(&ParamsSource::File(src.clone()), &dst, |_| {}))
            .unwrap_err();
        assert!(
            matches!(e, ParamsError::Mismatch { name, .. } if name == SPEND.name),
            "{e}"
        );
        assert!(!dst.join(SPEND.name).exists());
        assert!(!dst.join(format!("{}.part", SPEND.name)).exists());
        assert!(!status(&dst).present());
        assert_eq!(status(&dst).missing_bytes, TOTAL_BYTES);
        assert!(matches!(
            ensure_verified(&dst),
            Err(ParamsError::Missing(_))
        ));
    }

    #[test]
    fn oversized_bodies_stop_at_the_pin() {
        // A source longer than the pinned length is cut off at the pin, not written in full.
        let src = tmp("src-big");
        let f = File::create(src.join(SPEND.name)).unwrap();
        f.set_len(SPEND.bytes + 10).unwrap();
        let dst = tmp("dst-big");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let e = rt
            .block_on(download(&ParamsSource::File(src), &dst, |_| {}))
            .unwrap_err();
        assert!(e.to_string().contains("more than the pinned"), "{e}");
    }

    /// The real files, when this machine has them (a ycashd 4.5.0 install): a `file://` copy and
    /// a loopback HTTP server (chunked and Content-Length) both verify and land.
    #[test]
    fn real_parameters_verify_over_file_and_http_when_available() {
        let Some(have) = local_params_dir() else {
            eprintln!("no local Sapling parameters; skipped");
            return;
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dst = tmp("dst-file");
        let seen = AtomicU64::new(0);
        let s = rt
            .block_on(download(&ParamsSource::File(have.clone()), &dst, |p| {
                seen.store(p.done, Ordering::SeqCst);
                assert_eq!(p.total, TOTAL_BYTES);
            }))
            .unwrap();
        assert!(s.present() && s.verified, "{s:?}");
        assert_eq!(seen.load(Ordering::SeqCst), TOTAL_BYTES);
        ensure_verified(&dst).unwrap();
        // Already there: nothing to fetch, still verified.
        let again = rt
            .block_on(download(
                &ParamsSource::File(PathBuf::from("/nonexistent")),
                &dst,
                |_| {},
            ))
            .unwrap();
        assert!(again.verified);

        for chunked in [false, true] {
            let dst = tmp(if chunked { "dst-chunked" } else { "dst-length" });
            let port = rt.block_on(serve_dir(have.clone(), chunked));
            let src = ParamsSource::parse(&format!("http://127.0.0.1:{port}/p/")).unwrap();
            let s = rt.block_on(download(&src, &dst, |_| {})).unwrap();
            assert!(s.present() && s.verified, "chunked={chunked}: {s:?}");
        }
        // A file changed on disk after verification is refused at the next process's check.
        mark_verified(&dst, false);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(dst.join(OUTPUT.name))
            .unwrap();
        f.write_all(b"x").unwrap();
        drop(f);
        assert!(matches!(
            ensure_verified(&dst),
            Err(ParamsError::Mismatch { .. })
        ));
    }

    pub(crate) fn local_params_dir() -> Option<PathBuf> {
        let home = std::env::var("HOME").ok()?;
        [
            std::env::var("YEW_SAPLING_PARAMS").unwrap_or_default(),
            format!("{home}/Library/Application Support/ZcashParams"),
            format!("{home}/.zcash-params"),
        ]
        .into_iter()
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .find(|d| present(d, &SPEND) && present(d, &OUTPUT))
    }

    /// A one-request-per-connection HTTP server over `dir` (`/p/<name>`), with a redirect from
    /// `/p/<name>` to `/q/<name>` first so the redirect path is exercised.
    async fn serve_dir(dir: PathBuf, chunked: bool) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let dir = dir.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut b = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = s.read(&mut b).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&b[..n]);
                    }
                    let text = String::from_utf8_lossy(&req);
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if let Some(name) = path.strip_prefix("/p/") {
                        let resp = format!("HTTP/1.1 302 Found\r\nLocation: /q/{name}\r\nContent-Length: 0\r\n\r\n");
                        let _ = s.write_all(resp.as_bytes()).await;
                        return;
                    }
                    let name = path.trim_start_matches("/q/");
                    let Ok(body) = fs::read(dir.join(name)) else {
                        let _ = s
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        return;
                    };
                    if chunked {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        for c in body.chunks(100_000) {
                            let _ = s.write_all(format!("{:x}\r\n", c.len()).as_bytes()).await;
                            let _ = s.write_all(c).await;
                            let _ = s.write_all(b"\r\n").await;
                        }
                        let _ = s.write_all(b"0\r\n\r\n").await;
                    } else {
                        let _ = s
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = s.write_all(&body).await;
                    }
                });
            }
        });
        port
    }
}
