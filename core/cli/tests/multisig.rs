// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The multisig commands of `yew-cli` that need no server, run as the program: what a file that
//! is too large, endless or nested too deep is answered, and how an unchecked payment is shown.

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const SEED: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// A directory of this test run.
fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yew-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run `yew-cli` with `args` on regtest; a run of more than a minute is stopped and fails.
fn run(wallet: &std::path::Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_yew-cli"))
        .args(["--network", "regtest", "--wallet"])
        .arg(wallet)
        .args(args)
        .env("YEW_SEED", SEED)
        .env_remove("YEW_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(60) {
            child.kill().unwrap();
            panic!("yew-cli {args:?} did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The container text of the node's vector row `name`.
fn container(name: &str) -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/vectors/pq_multisig_static.json"
    );
    let file = std::fs::read_to_string(path).unwrap();
    let row = &file[file.find(&format!("\"name\": \"{name}\"")).unwrap()..];
    let key = "\"container\": \"";
    let value = &row[row.find(key).unwrap() + key.len()..];
    value[..value.find('"').unwrap()].to_string()
}

/// A payment that was not compared with the chain is shown with its amounts marked.
#[test]
fn an_unchecked_payment_is_marked() {
    let d = dir("show");
    let file = d.join("payment.txt");
    std::fs::write(&file, container("2-of-3, every kind of output") + "\n").unwrap();
    let out = run(
        &d.join("w.sqlite"),
        &["multisig-show", file.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    let lines =
        |start: &str| -> Vec<&str> { shown.lines().filter(|l| l.starts_with(start)).collect() };
    assert!(
        !lines("coin").is_empty() && lines("fee").len() == 1,
        "{shown}"
    );
    for line in lines("coin").iter().chain(&lines("fee")) {
        assert!(line.contains("(unchecked)"), "{line}");
    }
    assert_eq!(lines("unchecked").len(), 1, "{shown}");
    assert_eq!(lines("pays").len() + lines("change").len(), 5, "{shown}");
    assert_eq!(lines("signed").len(), 1, "{shown}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A file that never ends, one that is too long and one nested too deep are refused at once, by
/// every command that reads a file; nothing is imported.
#[test]
fn files_are_bounded_while_they_are_read() {
    let d = dir("bounds");
    let wallet = d.join("w.sqlite");
    let refused = |args: &[&str], why: &str| {
        let out = run(&wallet, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let said = text(&out.stderr);
        assert!(said.contains(why), "{args:?}: {said}");
    };
    let large = "is too large, or is not text";
    refused(&["multisig-show", "/dev/zero"], large);
    refused(&["multisig-import", "/dev/zero"], large);
    refused(
        &[
            "multisig-combine",
            d.join("out").to_str().unwrap(),
            "/dev/zero",
        ],
        large,
    );
    assert!(!d.join("out").exists());
    // an account file one byte above the limit, and one within it that is nested too deep
    let long = d.join("long.json");
    std::fs::write(&long, " ".repeat(yew_core::multisig::MAX_RECORD_SIZE + 1)).unwrap();
    refused(&["multisig-import", long.to_str().unwrap()], large);
    let deep = d.join("deep.json");
    std::fs::write(&deep, format!("{{\"k\":{}", "[".repeat(3_000))).unwrap();
    refused(
        &["multisig-import", deep.to_str().unwrap()],
        "pqmultisig-record-mismatch: it is nested too deep",
    );
    // a payment file one byte longer than the longest container text with its line end
    let long = d.join("long.txt");
    let size = yew_core::multisig_send::MAX_CONTAINER_TEXT + 3;
    std::fs::write(&long, "A".repeat(size)).unwrap();
    refused(&["multisig-show", long.to_str().unwrap()], large);
    // a container that is none
    let none = d.join("none.txt");
    std::fs::write(&none, "WVBNVA==\n").unwrap();
    refused(
        &["multisig-show", none.to_str().unwrap()],
        "pqmultisig-container-malformed",
    );
    let _ = std::fs::remove_dir_all(&d);
}
