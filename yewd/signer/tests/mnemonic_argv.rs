// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Decision record Y-W13 §5.9, M2, for the signer: a recovery phrase given on the command line
//! (`-mnemonic=<words>`) is erased from the argument area other processes read, with a
//! warning, and `-mnemonic=-` takes it from standard input instead.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yw13m-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

fn signer(d: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_yewd-signer"));
    c.arg(format!("-datadir={}", d.display())).arg("-regtest");
    c
}

fn public(d: &Path) -> String {
    let o = signer(d).arg("public").output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// `-mnemonic=-` reads the phrase from standard input and makes the seed the command-line
/// form makes; the command-line form warns.
#[test]
fn the_phrase_on_standard_input_makes_the_same_seed_and_the_command_line_form_warns() {
    let (a, b) = (dir("stdin"), dir("argv"));
    let mut c = signer(&a)
        .args(["init", "-mnemonic=-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(c.stdin.take().unwrap(), "  {PHRASE}  ").unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("WARNING"));

    let o = signer(&b)
        .args(["init", &format!("-mnemonic={PHRASE}")])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("WARNING: -mnemonic"), "{err}");
    assert!(!err.contains("abandon"), "{err}");

    assert_eq!(public(&a), public(&b));

    // an empty standard input is refused, not a new random seed
    let e = dir("empty");
    let o = signer(&e)
        .args(["init", "-mnemonic=-"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success());
    for d in [a, b, e] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The arguments of process `pid` as the system shows them to other processes.
#[cfg(target_os = "macos")]
fn shown_args(pid: i32) -> Vec<u8> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buf = vec![0u8; 1 << 20];
    let mut len = buf.len();
    // SAFETY: the buffer is `len` bytes long; sysctl writes at most that many.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(r, 0, "KERN_PROCARGS2");
    buf.truncate(len);
    buf
}
#[cfg(target_os = "linux")]
fn shown_args(pid: i32) -> Vec<u8> {
    std::fs::read(format!("/proc/{pid}/cmdline")).unwrap()
}

/// A phrase on a running signer's command line is gone from what other processes read once
/// it is listening (fails before: the phrase is there).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_phrase_on_the_command_line_is_erased_from_what_other_processes_read() {
    let d = dir("shown");
    let o = signer(&d)
        .args(["init", &format!("-mnemonic={PHRASE}")])
        .output()
        .unwrap();
    assert!(o.status.success());
    let sock = d.join("s.sock");
    let mut child = signer(&d)
        .arg("serve")
        .arg(format!("-socket={}", sock.display()))
        .arg(format!("-mnemonic={PHRASE}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let shown = shown_args(child.id() as i32);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    assert!(line.contains("listening"), "{line}");
    let text = String::from_utf8_lossy(&shown);
    assert!(text.contains("-mnemonic="), "the option itself stays");
    assert!(
        !text.contains("abandon"),
        "the phrase is still readable: {text}"
    );
}
