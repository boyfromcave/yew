// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The memory another machine's answer can take.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use yewd_yugen::node::{complete, ListError, Rpc};

struct Counted;
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
// SAFETY: the system allocator, with a count beside it.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        PEAK.fetch_max(NOW.fetch_add(l.size(), SeqCst) + l.size(), SeqCst);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), SeqCst);
        System.dealloc(p, l)
    }
}
#[global_allocator]
static ALLOC: Counted = Counted;

/// One test at a time: they share the count.
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn an_error_object_takes_no_more_than_its_text() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    const TEXT: usize = 16 << 20;
    for list in [false, true] {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let r = Rpc::new(&l.local_addr().unwrap().to_string(), "", "");
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut req, mut b) = (Vec::new(), [0u8; 4096]);
            while !complete(&req) {
                let n = s.read(&mut b).unwrap();
                req.extend_from_slice(&b[..n]);
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"error\":{\"code\":-7,\"message\":\"no\",\"data\":[0");
            let part = ",[]".repeat(1 << 14);
            for _ in 0..TEXT / part.len() {
                if s.write_all(part.as_bytes()).is_err() {
                    return;
                }
            }
            let _ = s.write_all(b"]}}");
        });
        let before = NOW.load(SeqCst);
        PEAK.store(before, SeqCst);
        if list {
            let e = r.call_list("x", serde_json::json!([]), 1000, &mut |_| Ok(())).unwrap_err();
            assert!(matches!(&e, ListError::Bad(m) if m.contains("too large")), "{e:?}");
        } else {
            let e = r.call("x", serde_json::json!([])).unwrap_err();
            assert_eq!((e.code, e.message.as_str()), (-7, "no"));
        }
        let took = PEAK.load(SeqCst) - before;
        assert!(took < if list { 2 << 20 } else { 5 * TEXT }, "{took}");
        t.join().unwrap();
    }
}

/// Two hosts with one address record; the answer to `endless` goes on for 60 MiB.
fn host(endless: &'static str, item: &'static str) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let name = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (mut req, mut b) = (Vec::new(), [0u8; 4096]);
            while !complete(&req) {
                let n = s.read(&mut b).unwrap();
                req.extend_from_slice(&b[..n]);
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            if !String::from_utf8_lossy(&req).contains(endless) {
                let z = "0".repeat(96);
                let _ = write!(s, r#"{{"result":{{"h":16,"n":1,"counts":[{{"h":16,"n":1}}],"aroot":"{}","note_root":"{z}"}},"error":null}}"#, &z[..64]);
                continue;
            }
            let _ = s.write_all(b"{\"result\":[");
            let part = item.repeat((1 << 16) / item.len());
            for _ in 0..(60 << 20) / part.len() {
                if s.write_all(part.as_bytes()).is_err() {
                    break;
                }
            }
            let _ = write!(s, "0],\"error\":null}}");
        }
    });
    name
}

#[test]
fn a_hosts_answers_have_sizes_of_their_own() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let locator = "\"0000000000000000000000000000000000000000000000000000000000000000\",";
    for (endless, item, why) in [("yh_getsyncroots", "[],", "too large"), ("yh_getlocators", locator, "more locators")] {
        let p = yewd_yugen::hosts::Pair::new(&format!("{},{}", host(endless, item), host(endless, item))).unwrap();
        let before = NOW.load(SeqCst);
        PEAK.store(before, SeqCst);
        let m = p.resolve_session(2, &[]).unwrap_err();
        let took = PEAK.load(SeqCst) - before;
        assert!(m.contains(why) && took < 8 << 20, "{endless}: {m}, {took}");
    }
}
