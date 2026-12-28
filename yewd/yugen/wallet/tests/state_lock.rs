// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The engine reads its state only once it holds the directory's lock: what it read is then
//! what the last run wrote.

mod common;

use yewd_yugen::node::Rpc;
use yewd_yugen::store::{lock, Store};

#[test]
fn the_state_is_read_under_the_lock() {
    let dir = std::env::temp_dir().join(format!("yewd-yugen-state-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // a pipe in the state file's place: the engine's read waits until the state is written into it
    let pipe = std::ffi::CString::new(Store::path(&dir).to_str().unwrap()).unwrap();
    // SAFETY: a valid C string.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let opening = {
        let dir = dir.clone();
        std::thread::spawn(move || loop {
            match common::engine_on(&dir, Rpc::new("127.0.0.1:1", "", ""), &[7; 32]) {
                // (this test's own look at the lock, below)
                Err(m) if m.contains("another run") => std::thread::yield_now(),
                r => return r.map(|_| ()),
            }
        })
    };
    // while it waits for the state, the lock is its own
    let mut held = false;
    for _ in 0..300 {
        held = lock(&dir).is_err_and(|m| m.contains("another run"));
        if held {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // (never waits for a reader: the engine's read is tried until it is there)
    let state = serde_json::to_vec(&Store { network: 2, ..Default::default() }).unwrap();
    let mut written = false;
    for _ in 0..3000 {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(Store::path(&dir)) {
            std::io::Write::write_all(&mut f, &state).unwrap();
            written = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(written, "the engine never read its state");
    opening.join().unwrap().unwrap();
    assert!(held, "the state was read before the lock was taken");
    lock(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
