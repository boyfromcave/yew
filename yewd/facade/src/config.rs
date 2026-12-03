// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The command line and the configuration file, ycashd-style: `-name=value`, `-name` (= 1),
//! `-noname` (= 0), `--name` accepted too; the file holds `name=value` lines, `#` comments.
//! The command line wins over the file. The contract is documented in `yewd/README.md`
//! ("Command line") for the harness (`YEWD_BIN`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::allowip::AllowIp;

/// The network, which picks the default RPC port and the data subdirectory (as ycashd's
/// `chainparamsbase.cpp`). `Test` is testnet-yb-fast (`-testnet -testnetprofile=fast`, the one
/// testnet profile YEW signs for: `yew_core::params::TestnetProfile`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Main,
    Test,
    Regtest,
}

/// The testnet's data subdirectory before yewd took ycashd's per-profile name (`testnet-yb-fast`).
pub const OLD_TESTNET_SUBDIR: &str = "testnet";

impl Network {
    /// ycashd's default RPC port, so tools that assume it reach the façade.
    pub fn default_rpc_port(self) -> u16 {
        match self {
            Network::Main => 8832,
            Network::Test | Network::Regtest => 18832,
        }
    }

    /// The subdirectory of `-datadir` that holds `.cookie` and the wallet (empty on mainnet):
    /// ycashd's (`chainparamsbase.cpp`), so on testnet it is the profile's, `testnet-yb-fast`.
    pub fn subdir(self) -> &'static str {
        match self {
            Network::Main => "",
            Network::Test => yew_core::params::TestnetProfile::Fast.datadir(),
            Network::Regtest => "regtest",
        }
    }

    /// The testnet profile (`Some("fast")` on testnet), as ycashd's `getblockchaininfo.testnetprofile`.
    pub fn testnet_profile(self) -> Option<&'static str> {
        match self {
            Network::Test => Some(yew_core::params::TestnetProfile::Fast.name()),
            Network::Main | Network::Regtest => None,
        }
    }

    /// How the startup line names the network: `main`, `test (testnet profile fast)`, `regtest`.
    pub fn label(self) -> String {
        match (self, self.testnet_profile()) {
            (_, Some(p)) => format!("test (testnet profile {p})"),
            (Network::Main, None) => "main".into(),
            _ => "regtest".into(),
        }
    }
}

/// The options yewd understands. Others are reported as ignored (stderr) and do not stop it,
/// so a harness can pass ycashd's wallet arguments wholesale (S4 gives them meaning).
pub const KNOWN: &[&str] = &[
    "conf",
    "datadir",
    "regtest",
    "testnet",
    "testnetprofile",
    "rpcbind",
    "rpcport",
    "rpcuser",
    "rpcpassword",
    "rpcallowip",
    "rpccookiefile",
    "backendrpcconnect",
    "backendrpcport",
    "backendrpccookiefile",
    "backendrpcuser",
    "backendrpcpassword",
    "stopbackend",
    "signer",
    "signerbin",
    "signerdir",
    "yugenwrap",
    "yugenbin",
    "yugenhosts",
    "yugenbundler",
    "yugenbundlerwait",
    "yugensyncdelay",
    "yugentimeout",
    "yugensandbox",
    "walletpoll",
    "initwallet",
    "exportdir",
    "paytxfee",
    "developerencryptwallet",
    "experimentalfeatures",
    "wallet",
    "rescan",
    "salvagewallet",
    "mnemonicfile",
    "sendchangeback",
    "yellowback",
    "paramsdir",
    "backendexitgrace",
    "backendlostexit",
    "backendindexer",
    "disablewallet",
    "mocktime",
    "pqfeerate",
    "pqfalconheight",
    "pqfalcon",
    "printtoconsole",
    "debug",
    "help",
    "?",
    "version",
];

/// The resolved configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub network: Network,
    pub datadir: PathBuf,
    /// Where the façade listens.
    pub bind: Vec<SocketAddr>,
    /// `rpcuser:rpcpassword`, or `None` for cookie authentication.
    pub user_pass: Option<(String, String)>,
    /// The cookie file the façade writes when `user_pass` is `None`.
    pub cookie_file: PathBuf,
    pub allow: AllowIp,
    /// The backend's JSON-RPC endpoint (kogany, or ycash6 `-disablewallet`).
    pub backend: SocketAddr,
    pub backend_auth: BackendAuth,
    /// `stop` stops the backend too (the harness bundle: the pair is one node, hazard H6).
    pub stop_backend: bool,
    /// A signer someone else runs: its Unix-domain socket (`yewd-signer serve`); without it the
    /// façade starts its own signer process.
    pub signer: Option<PathBuf>,
    /// The `yewd-signer` binary (S1 runs it as a child process); default beside `yewd`.
    pub signer_bin: Option<PathBuf>,
    /// The Yugen wallet engine `yewd-yugen` (`-yugenbin`; default: beside `yewd`, then `yewd/yugen/target`).
    pub yugen_bin: Option<PathBuf>,
    /// `-yugenwrap=<command>`: a command the engine is run under (a sandbox launcher that
    /// execs its arguments in place), split at spaces; the engine's command line follows it
    /// (decision record Y-W13 §5.4).
    pub yugen_wrap: Vec<String>,
    /// The Yugen mailbox host pair (`-yugenhosts=h1,h2`, each `https://host[:port]`, `http://host[:port]` or `host:port`; spec §17; M3): the short address.
    pub yugen_hosts: Option<String>,
    /// The Yugen bundlers (`-yugenbundler=<url>[,<url>]`, decision record yugen-bundler-first,
    /// rule 4): every transfer and deposit goes to the first that takes it; https://, or
    /// http:// to a loopback address. Empty: the leaf goes to the node.
    pub yugen_bundlers: Vec<yewd_bundler_client::Bundler>,
    /// `-yugenbundlerwait=<blocks>` (default 8): blocks a bundler has to get an accepted
    /// transfer mined before the one leaf fallback.
    pub yugen_bundler_wait: u32,
    /// `-yugenbundler` as given (credentials included), passed on to the engine.
    pub yugen_bundlers_raw: Option<String>,
    /// The upper bound of the scheduled Yugen sync's delay after a 16-block boundary, seconds
    /// (`-yugensyncdelay`; spec §17.8 item 1: 60).
    pub yugen_sync_delay: u64,
    /// The longest one engine run may take, seconds (`-yugentimeout`; default
    /// `yugen::ENGINE_TIMEOUT_S`): a run past it is stopped with its provers.
    pub yugen_timeout: u64,
    /// `-yugensandbox=0|1`: the engine under yewd's built-in sandbox (macOS `sandbox-exec`
    /// with `docs/isolation/yewd-yugen.sb`; decision record Y-W13 §5.6, C6). `None`: the
    /// platform's default (on for macOS, off elsewhere). A `-yugenwrap` launcher replaces it.
    pub yugen_sandbox: Option<bool>,
    /// The wallet's poll interval in milliseconds (the fallback wake-up; 0 = barrier only).
    pub wallet_poll_ms: u64,
    pub debug: bool,
    /// The ycashd wallet arguments yewd gives meaning to (S4).
    pub wallet_args: crate::wallet::WalletArgs,
    /// With `-stopbackend`: exit when the backend has been unreachable this many seconds after
    /// it was reachable (the pair is one node, H6); 0 = never.
    pub backend_exit_grace: u64,
    /// With `-stopbackend` and a cookie: `-backendlostexit=<secs>`, end this process with SIGKILL
    /// once the backend has been gone this long with its cookie left on disk (it crashed: a clean
    /// stop removes the cookie), so the pair ends as a crashed ycashd would; 0 = never. Default 10
    /// on regtest, 0 elsewhere.
    pub backend_lost_exit: u64,
    /// kogany's indexer gRPC listener (`-backendindexer=<ip:port>`): its `ChainTipChange` and
    /// `MempoolChange` streams wake the wallet (H3, H4); never the source of truth.
    pub backend_indexer: Option<SocketAddr>,
    /// `-disablewallet` (ycashd's): no wallet is opened and no wallet method is served; the façade
    /// is the node's RPC alone (a node a script starts without a wallet, in the harness's pairs).
    pub disable_wallet: bool,
    /// `-mocktime=<t>` (ycashd's): the façade's clock starts mocked (H11).
    pub mocktime: i64,
    /// `-pqfeerate=<YEC/kB>` (ycashd's wallet fee option): the size-priced fees' rate without a price.
    pub pq_fee_rate: i64,
    /// `-pqfalconheight=<h>` / `-pqfalcon=1` (= 0): the regtest Falcon height; -1 = not given.
    pub falcon_height: i64,
    /// Options given but not understood (reported at start).
    pub ignored: Vec<String>,
}

/// How the façade authenticates to the backend.
#[derive(Clone, Debug)]
pub enum BackendAuth {
    /// The backend's `.cookie` (`__cookie__:<hex>`), re-read whenever the backend answers 401
    /// (a restarted backend writes a new one).
    Cookie(PathBuf),
    UserPass(String, String),
}

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(m: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(m.into()))
}

/// Parsed `name -> values` (a name may repeat: `rpcbind`, `rpcallowip`).
#[derive(Clone, Debug, Default)]
pub struct Args(BTreeMap<String, Vec<String>>);

impl Args {
    /// From the command line (without the program name).
    pub fn from_cli<I: IntoIterator<Item = String>>(it: I) -> Result<Self, ConfigError> {
        let mut a = Args::default();
        for arg in it {
            let Some(body) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
                return err(format!(
                    "yewd: unexpected argument {arg:?} (options start with -)"
                ));
            };
            a.push_option(body);
        }
        Ok(a)
    }

    /// From a configuration file's text.
    pub fn from_conf(text: &str) -> Self {
        let mut a = Args::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if !line.is_empty() {
                a.push_option(line);
            }
        }
        a
    }

    fn push_option(&mut self, body: &str) {
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n.trim().to_string(), v.trim().to_string()),
            None => match body.strip_prefix("no") {
                // `-nofoo` = `-foo=0`, as ycashd (only for a known option, so `-nonsense` stays itself)
                Some(rest) if KNOWN.contains(&rest) => (rest.to_string(), "0".to_string()),
                _ => (body.to_string(), "1".to_string()),
            },
        };
        self.0.entry(name).or_default().push(value);
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|v| v.last()).map(String::as_str)
    }

    pub fn all(&self, name: &str) -> &[String] {
        self.0.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn flag(&self, name: &str) -> bool {
        matches!(self.get(name), Some(v) if v != "0" && !v.is_empty())
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// `other` fills what `self` lacks (the command line over the file).
    pub fn over(mut self, other: Args) -> Self {
        for (k, v) in other.0 {
            self.0.entry(k).or_insert(v);
        }
        self
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

fn default_datadir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".yewd")
}

fn parse_port(name: &str, v: &str) -> Result<u16, ConfigError> {
    match v.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => err(format!("yewd: -{name}={v} is not a port")),
    }
}

fn parse_bind(v: &str, port: u16) -> Result<SocketAddr, ConfigError> {
    if let Ok(sa) = v.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let host = v.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(SocketAddr::new(ip, port)),
        Err(_) => err(format!(
            "yewd: -rpcbind={v} is not an IP address (host names are not resolved)"
        )),
    }
}

impl Config {
    /// A testnet wallet directory of an older yewd (`<datadir>/testnet`) with no
    /// `<datadir>/testnet-yb-fast` beside it: refuse rather than start an empty wallet next to it.
    pub fn check_old_testnet_dir(network: Network, datadir: &Path) -> Result<(), ConfigError> {
        let old = datadir.join(OLD_TESTNET_SUBDIR);
        let new = datadir.join(network.subdir());
        if network == Network::Test && old.is_dir() && !new.exists() {
            return err(format!(
                "yewd: {} is the testnet directory of an older yewd; testnet-yb-fast's is now {} \
                 (ycashd's name for the profile): move it there and start again",
                old.display(),
                new.display()
            ));
        }
        Ok(())
    }

    /// Resolve the command line, reading `-conf` (default `<datadir>/yewd.conf`, optional).
    pub fn load(cli: Args) -> Result<Self, ConfigError> {
        let (a, datadir) = Self::merged(cli)?;
        Self::resolve(a, datadir)
    }

    /// The command line over the configuration file, and the data directory.
    pub fn merged(cli: Args) -> Result<(Args, PathBuf), ConfigError> {
        let datadir = cli
            .get("datadir")
            .map(PathBuf::from)
            .unwrap_or_else(default_datadir);
        let conf_given = cli.get("conf").map(PathBuf::from);
        let conf_path = match &conf_given {
            Some(p) if p.is_relative() => datadir.join(p),
            Some(p) => p.clone(),
            None => datadir.join("yewd.conf"),
        };
        let file = match std::fs::read_to_string(&conf_path) {
            Ok(t) => Args::from_conf(&t),
            Err(e) if conf_given.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
                Args::default()
            }
            Err(e) => return err(format!("yewd: cannot read {}: {e}", conf_path.display())),
        };
        // a bundler's credentials never on yewd's command line, which any local user reads
        // with ps: yewd.conf, or the environment variable (decision record yugen-bundler-first)
        if cli.get("yugenbundler").is_some_and(|v| {
            v.split(',').any(|u| {
                u.split_once("://")
                    .is_some_and(|(_, r)| r.split('/').next().unwrap_or("").contains('@'))
            })
        }) {
            return err(format!(
                "yewd: -yugenbundler with credentials on the command line is refused (visible in ps): put it in yewd.conf or the environment variable {}",
                yewd_bundler_client::BUNDLERS_ENV
            ));
        }
        let mut file = file;
        if file.get("yugenbundler").is_none() && cli.get("yugenbundler").is_none() {
            if let Ok(v) = std::env::var(yewd_bundler_client::BUNDLERS_ENV) {
                file = file.over(Args::from_conf(&format!("yugenbundler={v}\n")));
            }
        }
        Ok((cli.over(file), datadir))
    }

    /// The network the merged options name.
    /// `-testnetprofile=<profile>` as ycashd's (`chainparamsbase.cpp` `ChainNameFromCommandLine`):
    /// only with `-testnet`; `fast`, `slow` or `legacy`. yewd signs for `fast` only, so `slow` and
    /// `legacy` are refused with the reason; `-testnet` alone is `fast` (ycashd requires the
    /// option, yewd has one profile to default to).
    pub fn network_of(a: &Args) -> Result<Network, ConfigError> {
        use yew_core::params::TestnetProfile;
        let testnet = a.flag("testnet");
        let profile = a.get("testnetprofile");
        if profile.is_some() && !testnet {
            return err("yewd: -testnetprofile requires -testnet");
        }
        match (a.flag("regtest"), testnet) {
            (true, true) => err("yewd: -regtest and -testnet together"),
            (true, false) => Ok(Network::Regtest),
            (false, true) => {
                let name = profile.unwrap_or("fast");
                let p = TestnetProfile::from_name(name).ok_or_else(|| {
                    ConfigError(format!(
                        "yewd: unknown -testnetprofile '{name}': fast, slow or legacy"
                    ))
                })?;
                p.network().map_err(|e| ConfigError(format!("yewd: {e}")))?;
                Ok(Network::Test)
            }
            _ => Ok(Network::Main),
        }
    }

    /// Resolve already merged options.
    pub fn resolve(a: Args, datadir: PathBuf) -> Result<Self, ConfigError> {
        let network = Self::network_of(&a)?;
        let port = match a.get("rpcport") {
            Some(v) => parse_port("rpcport", v)?,
            None => network.default_rpc_port(),
        };
        let bind = if a.all("rpcbind").is_empty() {
            vec![SocketAddr::from(([127, 0, 0, 1], port))]
        } else {
            a.all("rpcbind")
                .iter()
                .map(|v| parse_bind(v, port))
                .collect::<Result<_, _>>()?
        };
        let user_pass = match (a.get("rpcuser"), a.get("rpcpassword")) {
            (_, None) | (_, Some("")) => None,
            (u, Some(p)) => Some((u.unwrap_or("").to_string(), p.to_string())),
        };
        let netdir = datadir.join(network.subdir());
        Self::check_old_testnet_dir(network, &datadir)?;
        let cookie_file = match a.get("rpccookiefile") {
            Some(p) if Path::new(p).is_relative() => netdir.join(p),
            Some(p) => PathBuf::from(p),
            None => netdir.join(".cookie"),
        };
        let allow =
            AllowIp::parse(a.all("rpcallowip")).map_err(|e| ConfigError(format!("yewd: {e}")))?;
        let backend_host = a.get("backendrpcconnect").unwrap_or("127.0.0.1");
        let Some(backend_port) = a.get("backendrpcport") else {
            return err("yewd: -backendrpcport is required (the wallet-less node's RPC port)");
        };
        let backend_port = parse_port("backendrpcport", backend_port)?;
        let backend = parse_bind(backend_host, backend_port).map_err(|_| {
            ConfigError(format!(
                "yewd: -backendrpcconnect={backend_host} is not an IP address"
            ))
        })?;
        let backend_auth = match (a.get("backendrpccookiefile"), a.get("backendrpcpassword")) {
            (Some(c), None) => BackendAuth::Cookie(PathBuf::from(c)),
            (None, Some(p)) => BackendAuth::UserPass(
                a.get("backendrpcuser").unwrap_or("").to_string(),
                p.to_string(),
            ),
            (Some(_), Some(_)) => {
                return err("yewd: give -backendrpccookiefile or -backendrpcpassword, not both")
            }
            (None, None) => return err(
                "yewd: -backendrpccookiefile (or -backendrpcuser/-backendrpcpassword) is required",
            ),
        };
        let ignored = a
            .names()
            .filter(|n| !KNOWN.contains(n))
            .map(|n| format!("-{n}"))
            .collect();
        Ok(Config {
            network,
            datadir,
            bind,
            user_pass,
            cookie_file,
            allow,
            backend,
            backend_auth,
            stop_backend: a.flag("stopbackend"),
            signer: a.get("signer").map(PathBuf::from),
            signer_bin: a.get("signerbin").map(PathBuf::from),
            yugen_bin: a.get("yugenbin").map(PathBuf::from),
            yugen_wrap: a
                .get("yugenwrap")
                .map(|w| w.split_whitespace().map(String::from).collect())
                .unwrap_or_default(),
            yugen_hosts: a.get("yugenhosts").map(String::from),
            yugen_bundlers: yewd_bundler_client::parse_list(a.get("yugenbundler").unwrap_or(""))
                .map_err(|e| ConfigError(format!("yewd: -yugenbundler: {e}")))?,
            yugen_bundlers_raw: a.get("yugenbundler").map(String::from),
            yugen_bundler_wait: match a.get("yugenbundlerwait") {
                None => yewd_bundler_client::DEFAULT_WAIT_BLOCKS,
                Some(v) => v.parse().ok().filter(|&w| w > 0).ok_or_else(|| {
                    ConfigError(format!(
                        "yewd: -yugenbundlerwait={v} is not a number of blocks above 0"
                    ))
                })?,
            },
            yugen_sync_delay: a
                .get("yugensyncdelay")
                .and_then(|v| v.parse().ok())
                .unwrap_or(60)
                .min(60),
            yugen_sandbox: match a.get("yugensandbox") {
                None => None,
                Some("0") => Some(false),
                Some("1") | Some("") => Some(true),
                Some(v) => {
                    return Err(ConfigError(format!("yewd: -yugensandbox={v}: 0 or 1")));
                }
            },
            yugen_timeout: match a.get("yugentimeout") {
                Some(v) => v.parse().ok().filter(|&t| t > 0).ok_or_else(|| {
                    ConfigError(format!(
                        "yewd: -yugentimeout={v} is not a number of seconds above 0"
                    ))
                })?,
                None => crate::yugen::ENGINE_TIMEOUT_S,
            },
            wallet_poll_ms: match a.get("walletpoll") {
                Some(v) => v.parse().map_err(|_| {
                    ConfigError(format!(
                        "yewd: -walletpoll={v} is not a number of milliseconds"
                    ))
                })?,
                None => 1000,
            },
            debug: a.has("debug"),
            wallet_args: crate::wallet::WalletArgs {
                rpc_threads: a.get("rpcthreads").and_then(|v| v.parse().ok()),
                opts: yewd_wallet::admin::Opts {
                    export_dir: a.get("exportdir").map(PathBuf::from),
                    // ycashd needs -experimentalfeatures -developerencryptwallet; the harness hands
                    // those to the backend, so yewd allows encryption unless told 0 (F-S4-3)
                    encrypt_allowed: a.get("developerencryptwallet") != Some("0"),
                    send_change_back: a.get("sendchangeback").is_some_and(|v| v != "0"),
                    // ycashd's -yellowback=0 (H6): acknowledge a has-held-YED wallet's YED outputs
                    // as spendable while Yellowback is not live
                    yellowback_ack: a.get("yellowback") == Some("0"),
                    paytxfee: match a.get("paytxfee") {
                        Some(v) => yewd_wallet::json::parse_amount(v).ok_or_else(|| {
                            ConfigError(format!("yewd: -paytxfee={v} is not an amount"))
                        })?,
                        None => 0,
                    },
                    params_dir: a.get("paramsdir").map(PathBuf::from),
                },
                wallet_file: a.get("wallet").map(PathBuf::from),
                signer_dir: a.get("signerdir").map(PathBuf::from),
                rescan: a.flag("rescan"),
                salvage: a.flag("salvagewallet"),
                mnemonic_file: a.get("mnemonicfile").map(PathBuf::from),
            },
            falcon_height: match (a.get("pqfalconheight"), a.get("pqfalcon")) {
                (Some(v), _) => v.parse().map_err(|_| {
                    ConfigError(format!("yewd: -pqfalconheight={v} is not a height"))
                })?,
                (None, Some("1" | "")) => 0,
                _ => -1,
            },
            pq_fee_rate: match a.get("pqfeerate") {
                Some(v) => yewd_wallet::json::parse_amount(v)
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        ConfigError(format!("Invalid amount for -pqfeerate=<amount>: '{v}'"))
                    })?,
                None => 0,
            },
            mocktime: match a.get("mocktime") {
                Some(v) => v.parse().map_err(|_| {
                    ConfigError(format!("yewd: -mocktime={v} is not a number of seconds"))
                })?,
                None => 0,
            },
            disable_wallet: a.get("disablewallet").is_some_and(|v| v != "0")
                || a.flag("disablewallet"),
            backend_indexer: match a.get("backendindexer") {
                Some(v) => Some(v.parse().map_err(|_| {
                    ConfigError(format!("yewd: -backendindexer={v} is not an ip:port"))
                })?),
                None => None,
            },
            backend_exit_grace: match a.get("backendexitgrace") {
                Some(v) => v.parse().map_err(|_| {
                    ConfigError(format!(
                        "yewd: -backendexitgrace={v} is not a number of seconds"
                    ))
                })?,
                None => 20,
            },
            backend_lost_exit: match a.get("backendlostexit") {
                Some(v) => v.parse().map_err(|_| {
                    ConfigError(format!(
                        "yewd: -backendlostexit={v} is not a number of seconds"
                    ))
                })?,
                None if network == Network::Regtest => 10,
                None => 0,
            },
            ignored,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(v: &[&str]) -> Args {
        Args::from_cli(v.iter().map(|s| s.to_string())).unwrap()
    }

    #[test]
    fn regtest_defaults() {
        let c = Config::resolve(
            cli(&[
                "-regtest",
                "-backendrpcport=28832",
                "-backendrpccookiefile=/b/.cookie",
            ]),
            PathBuf::from("/d"),
        )
        .unwrap();
        assert_eq!(c.network, Network::Regtest);
        assert_eq!(c.bind, vec!["127.0.0.1:18832".parse().unwrap()]);
        assert_eq!(c.cookie_file, PathBuf::from("/d/regtest/.cookie"));
        assert!(c.user_pass.is_none());
        assert!(!c.stop_backend);
        assert_eq!(c.backend_lost_exit, 10);
        assert_eq!(c.backend, "127.0.0.1:28832".parse().unwrap());
    }

    /// `-testnetprofile` as ycashd's: fast (the default with `-testnet`) is testnet-yb-fast, with
    /// ycashd's data subdirectory and RPC port; slow and legacy are refused with the reason; the
    /// option without `-testnet` and an unknown profile are errors. Mainnet and regtest unchanged.
    #[test]
    fn testnet_profiles() {
        let dir = std::env::temp_dir().join(format!("yewd-tp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for args in [
            &["-testnet", "-backendrpcport=1", "-backendrpcpassword=x"][..],
            &[
                "-testnet",
                "-testnetprofile=fast",
                "-backendrpcport=1",
                "-backendrpcpassword=x",
            ][..],
        ] {
            let c = Config::resolve(cli(args), dir.clone()).unwrap();
            assert_eq!(c.network, Network::Test);
            assert_eq!(c.network.testnet_profile(), Some("fast"));
            assert_eq!(c.network.label(), "test (testnet profile fast)");
            assert_eq!(c.bind[0].port(), 18832);
            assert_eq!(c.cookie_file, dir.join("testnet-yb-fast/.cookie"));
            assert!(c.ignored.is_empty(), "{:?}", c.ignored);
        }
        for (args, want) in [
            (&["-testnet", "-testnetprofile=slow"][..], "not supported"),
            (&["-testnet", "-testnetprofile=legacy"][..], "not supported"),
            (
                &["-testnet", "-testnetprofile=testnet3"][..],
                "unknown -testnetprofile",
            ),
            (&["-testnetprofile=fast"][..], "requires -testnet"),
        ] {
            let mut a = args.to_vec();
            a.extend(["-backendrpcport=1", "-backendrpcpassword=x"]);
            let e = Config::resolve(cli(&a), dir.clone()).unwrap_err();
            assert!(e.0.contains(want), "{args:?}: {}", e.0);
        }
        // an older yewd's <datadir>/testnet is not silently replaced by an empty wallet
        std::fs::create_dir_all(dir.join("testnet")).unwrap();
        let e = Config::resolve(
            cli(&["-testnet", "-backendrpcport=1", "-backendrpcpassword=x"]),
            dir.clone(),
        )
        .unwrap_err();
        assert!(e.0.contains("move it there"), "{}", e.0);
        std::fs::create_dir_all(dir.join("testnet-yb-fast")).unwrap();
        assert!(Config::resolve(
            cli(&["-testnet", "-backendrpcport=1", "-backendrpcpassword=x"]),
            dir.clone()
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        // mainnet and regtest: no profile, their directories and ports as before
        assert_eq!(Network::Main.testnet_profile(), None);
        assert_eq!(Network::Main.subdir(), "");
        assert_eq!(Network::Regtest.subdir(), "regtest");
        assert_eq!(Network::Main.default_rpc_port(), 8832);
        assert_eq!(Network::Main.label(), "main");
        assert_eq!(Network::Regtest.label(), "regtest");
    }

    #[test]
    fn cli_over_file_and_ignored_options() {
        let file = Args::from_conf(
            "regtest=1\nrpcuser=u\nrpcpassword=p # c\nrpcport=19000\nshowmetrics=0\n",
        );
        let a = cli(&[
            "-rpcport=19001",
            "--stopbackend",
            "-keypool=1",
            "-backendrpcport=1",
            "-backendrpcpassword=x",
        ])
        .over(file);
        let c = Config::resolve(a, PathBuf::from("/d")).unwrap();
        assert_eq!(c.bind[0].port(), 19001);
        assert_eq!(c.user_pass, Some(("u".into(), "p".into())));
        assert!(c.stop_backend);
        assert_eq!(
            c.ignored,
            vec!["-keypool".to_string(), "-showmetrics".to_string()]
        );
    }

    #[test]
    fn negation_and_errors() {
        assert!(!cli(&["-nostopbackend"]).flag("stopbackend"));
        assert!(Config::resolve(cli(&["-regtest"]), PathBuf::from("/d")).is_err());
        assert!(Config::resolve(cli(&["-backendrpcport=1"]), PathBuf::from("/d")).is_err());
        assert!(Args::from_cli(["plain".to_string()]).is_err());
    }
}
