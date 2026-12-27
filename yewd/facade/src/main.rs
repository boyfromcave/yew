// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! `yewd`: the YEW core as a daemon. The command line is documented in `yewd/README.md`.

use yewd_facade::{Args, Config};

const USAGE: &str = "\
yewd: a ycashd-compatible wallet-RPC façade in front of a wallet-less node (kogany or ycashd -disablewallet)

Usage: yewd [options]

  -datadir=<dir>              data directory (default ~/.yewd); the cookie is <datadir>/<net>/.cookie
  -conf=<file>                configuration file (default <datadir>/yewd.conf; relative to -datadir)
  -regtest | -testnet         network (default mainnet); picks the default -rpcport and the cookie subdirectory
  -testnetprofile=<profile>   with -testnet: fast (the default; <datadir>/testnet-yb-fast). slow and legacy are refused
  -rpcbind=<ip>[:port]        listen address, repeatable (default 127.0.0.1)
  -rpcport=<port>             listen port (default 8832, 18832 on testnet and regtest: ycashd's)
  -rpcuser=<u> -rpcpassword=<p>   client credentials (without -rpcpassword: cookie authentication)
  -rpccookiefile=<file>       where to write the cookie (relative to <datadir>/<net>)
  -rpcallowip=<ip|ip/n|ip/mask>   allow a client subnet, repeatable (loopback is always allowed)
  -backendrpcconnect=<ip>     the node's RPC address (default 127.0.0.1)
  -backendrpcport=<port>      the node's RPC port (required)
  -backendrpccookiefile=<file>    the node's .cookie (re-read after a 401)
  -backendrpcuser=<u> -backendrpcpassword=<p>   instead of the cookie
  -stopbackend                `stop` stops the node too (the harness bundle)
  -backendindexer=<ip:port>   kogany's indexer gRPC listener: its chain-tip and mempool streams wake the wallet
  -signer=<socket>            a running signer's Unix socket (default: start yewd-signer serve)
  -signerbin=<file>           the yewd-signer binary (default: beside yewd)
  -walletpoll=<ms>            how often the wallet follows the node between calls (default 1000; 0 = only at calls)
  -initwallet                 create the wallet (seed in the signer, birthday 0), print its transparent coinbase address, exit
                              (once a coinbase pays post-quantum addresses only, mine to `getnewaddress pq`)
  -mnemonicfile=<file>        a new wallet takes its seed from the recovery phrase in <file> (read by the signer)
  -debug                      log every method called
  -version                    print the version and exit

Other options are reported and ignored (ycashd wallet options are accepted for the harness).";

/// As `yewd-signer`'s: no attach or memory read by another process of this user, as far as
/// the platform lets a process arrange that for itself (decision record Y-W13 §5.6). This
/// process holds the signer's channel and, with the RPC passphrase forms, sees passphrases.
fn harden_process() {
    #[cfg(target_os = "linux")]
    // SAFETY: prctl with integer arguments only.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(target_os = "macos")]
    // SAFETY: ptrace(PT_DENY_ATTACH) takes no pointer it reads.
    unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

fn main() {
    harden_process();
    // Linux: an orphan of the Yugen engine is adopted by yewd, where the stray sweep finds
    // it (fifth review round, F); before yewd starts any process
    yewd_facade::yugen::become_subreaper();
    let cli = match Args::from_cli(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            // a password given in a form the parser refuses (its value as a word of its own)
            // is erased too before the message
            let _ = yewd_facade::argv::scrub_secrets();
            eprintln!("{e}\n\n{USAGE}");
            std::process::exit(1);
        }
    };
    // a password on the command line (decision record Y-W13 §5.9, M2): erased from the
    // argument area other processes read, now that it is parsed, and said loudly
    let secrets: Vec<&str> = yewd_facade::argv::SECRET_OPTIONS
        .iter()
        .copied()
        .filter(|n| cli.get(n).is_some())
        .collect();
    let scrubbed = yewd_facade::argv::scrub_secrets().is_some();
    if !secrets.is_empty() {
        eprintln!("{}", yewd_facade::argv::warning(&secrets, scrubbed));
    }
    if cli.has("help") || cli.has("?") {
        println!("{USAGE}");
        return;
    }
    if cli.has("version") {
        println!(
            "yewd {} (yew-core {})",
            env!("CARGO_PKG_VERSION"),
            yewd_wallet::CORE_VERSION
        );
        return;
    }
    if cli.has("initwallet") {
        // H8: the harness creates the wallet before the backend starts, and gives the backend
        // `-mineraddress=<the printed address>`. The address is transparent: a backend whose next
        // block is at or past step 2 of the post-quantum coinbase rule takes `getnewaddress pq` instead
        // (it needs the running pair; README, "Which address to mine to, by height").
        let code = match Config::merged(cli).and_then(|(a, datadir)| {
            let net = Config::network_of(&a)?;
            Config::check_old_testnet_dir(net, &datadir)?;
            let bin = a
                .get("signerbin")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(yewd_facade::wallet::default_signer_bin);
            let mnemonic = a.get("mnemonicfile").map(std::path::PathBuf::from);
            yewd_facade::wallet::WalletService::init_offline(
                net,
                &datadir,
                bin,
                mnemonic.as_deref(),
                a.has("wallet"),
                a.get("signerdir").map(std::path::Path::new),
            )
            .map_err(yewd_facade::config::ConfigError)
        }) {
            Ok((addr, sapling, moved)) => {
                // saplingaddress: a coinbase address that names no YED payout key on either line
                // (MINER-2 takes a P2PKH -mineraddress / miner_address only; finding F-S5-9);
                // movedaside: <net>/wallet.dat was removed, the old wallet went there (F-S5-17)
                let mut out = serde_json::json!({ "mineaddress": addr, "saplingaddress": sapling });
                if let Some(m) = moved {
                    out["movedaside"] = serde_json::Value::String(m.display().to_string());
                }
                println!("{out}");
                0
            }
            Err(e) => {
                eprintln!("yewd: -initwallet: {e}");
                1
            }
        };
        std::process::exit(code);
    }
    let cfg = match Config::load(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    for o in &cfg.ignored {
        eprintln!("yewd: ignoring option {o} (not used by this version)");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = rt.block_on(async {
        let running = match yewd_facade::start(&cfg).await {
            Ok(r) => r,
            Err(e) => {
                eprintln!("yewd: cannot start: {e}");
                return 1;
            }
        };
        eprintln!(
            "yewd: listening on {:?}, network {}, backend {} ({})",
            running.addrs,
            cfg.network.label(),
            cfg.backend,
            if cfg.user_pass.is_some() {
                "rpcpassword"
            } else {
                "cookie"
            }
        );
        // said once, loudly, when the node has a wallet of its own (yewd expects none)
        tokio::spawn(yewd_facade::yugen::warn_backend_wallet());
        let facade = running.facade.clone();
        tokio::spawn(async move {
            wait_for_signal().await;
            eprintln!("yewd: signal received, stopping");
            facade.shutdown();
        });
        let _ = running.task.await;
        drop(running.cookie);
        eprintln!("yewd: stopped");
        0
    });
    std::process::exit(code);
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
