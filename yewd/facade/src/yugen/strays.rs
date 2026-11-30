// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Engine processes left over from a run (decision record Y-W13 §5.9, M1): a process of the
//! engine that made a session of its own after a double fork is in neither the engine's tree
//! nor its process group, so the run's end does not reach it. yewd finds every process whose
//! executable is the engine's and that no live run (this yewd's or another yewd's) owns, and
//! kills it, before each run and after it.

use std::path::{Path, PathBuf};

/// One process as the system lists it: its number, its parent's, its user, and its
/// executable (`None` when the system does not tell, e.g. another user's process).
#[derive(Clone, Debug)]
pub(crate) struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub exe: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
pub(crate) fn list() -> Vec<Proc> {
    // SAFETY: a null buffer asks for the number of processes.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let mut pids = vec![0i32; (n.max(0) as usize) + 256];
    // SAFETY: the buffer holds `pids.len()` pids; the call answers how many it wrote.
    let n = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    pids.truncate(n.max(0) as usize);
    let mut out = Vec::with_capacity(pids.len());
    for pid in pids.into_iter().filter(|&p| p > 0) {
        // SAFETY: `info` is a zeroed proc_bsdinfo of the size the call is given.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let sz = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        // SAFETY: as above.
        let r = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                sz,
            )
        };
        if r != sz {
            continue; // gone, or not ours to ask about
        }
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer is PROC_PIDPATHINFO_MAXSIZE bytes long.
        let k = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        let exe = (k > 0).then(|| {
            use std::os::unix::ffi::OsStrExt;
            PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..k as usize]))
        });
        out.push(Proc {
            pid,
            ppid: info.pbi_ppid as i32,
            uid: info.pbi_uid,
            exe,
        });
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn list() -> Vec<Proc> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(st) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // "pid (comm) state ppid ...": comm may hold spaces and parentheses
        let Some(ppid) = st
            .rfind(')')
            .and_then(|i| st[i + 1..].split_whitespace().nth(1))
            .and_then(|x| x.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(md) = std::fs::metadata(format!("/proc/{pid}")) else {
            continue;
        };
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| strip_deleted(&p));
        out.push(Proc {
            pid,
            ppid,
            uid: md.uid(),
            exe,
        });
    }
    out
}

/// A Linux `/proc/<pid>/exe` link of a file replaced since the process started ends in
/// " (deleted)": the path it was started from.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn strip_deleted(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_suffix(" (deleted)") {
        Some(t) => PathBuf::from(t),
        None => p.to_path_buf(),
    }
}

/// The real path of `p` for comparing with an executable the system names.
pub(crate) fn real(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// The processes of this user whose executable is `engine` and that were **orphaned**: above
/// it, past the processes of the engine itself, is the system's first process or a reaper of
/// orphans (a Linux user manager, `systemd`), never the program that started the run. A
/// process of a live run has its engine's starter there (this yewd, another yewd, a node
/// that runs the same binary as its prover, a launcher, a shell), and is left alone; one
/// whose engine ended under it was adopted, and is a stray. (`my_exe` is not used to decide;
/// a run of this process is found through `me`.)
pub(crate) fn strays(all: &[Proc], engine: &Path, me: i32, my_exe: &Path) -> Vec<i32> {
    let _ = my_exe;
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let by_pid: std::collections::HashMap<i32, &Proc> = all.iter().map(|p| (p.pid, p)).collect();
    let is_engine = |p: &Proc| p.exe.as_deref() == Some(engine);
    let reaper = |q: &Proc| {
        q.pid <= 1
            || q.exe
                .as_deref()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "systemd" || n == "init" || n == "launchd")
    };
    let owned = |p: &Proc| {
        let mut cur = p.ppid;
        for _ in 0..4096 {
            if cur == me {
                return true;
            }
            if cur <= 1 {
                return false;
            }
            let Some(q) = by_pid.get(&cur) else {
                return false; // its parent is gone: adopted next, a stray
            };
            if !is_engine(q) {
                return !reaper(q);
            }
            cur = q.ppid;
        }
        false
    };
    all.iter()
        .filter(|p| p.pid != me && p.uid == uid && is_engine(p) && !owned(p))
        .map(|p| p.pid)
        .collect()
}

/// Kills every stray process of the engine `engine` (stopped first, so none forks another
/// while the rest are killed) and answers the numbers of those still there a moment later
/// (`[]`: none is left).
pub(crate) fn sweep(engine: &Path) -> Vec<i32> {
    let engine = real(engine);
    // SAFETY: getpid cannot fail.
    let me = unsafe { libc::getpid() };
    let my_exe = std::env::current_exe()
        .map(|p| real(&p))
        .unwrap_or_default();
    let mut left = Vec::new();
    for round in 0..50 {
        left = strays(&list(), &engine, me, &my_exe);
        if left.is_empty() {
            return left;
        }
        for &p in &left {
            // SAFETY: a process of this user that runs the engine and no run owns.
            unsafe { libc::kill(p, libc::SIGSTOP) };
        }
        for &p in &left {
            // SAFETY: as above.
            unsafe { libc::kill(p, libc::SIGKILL) };
        }
        if round > 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    left
}

#[cfg(test)]
thread_local! {
    /// Tests: what the next [`sweep_after_run`] of this thread answers instead of sweeping
    /// (a process that could not be stopped is not something a test can make).
    pub(crate) static LEFT_AFTER_RUN: std::cell::RefCell<Option<Vec<i32>>> =
        const { std::cell::RefCell::new(None) };
}

/// [`sweep`] at the end of a run.
pub(crate) fn sweep_after_run(engine: &Path) -> Vec<i32> {
    #[cfg(test)]
    if let Some(v) = LEFT_AFTER_RUN.with(|l| l.borrow_mut().take()) {
        return v;
    }
    sweep(engine)
}

/// The number of processes of this user (the engine's process limit is this plus a margin).
#[cfg(target_os = "macos")]
pub(crate) fn mine() -> usize {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    list().iter().filter(|p| p.uid == uid).count()
}

/// The number of threads of this user's processes: Linux's `RLIMIT_NPROC` counts threads.
#[cfg(not(target_os = "macos"))]
pub(crate) fn mine() -> usize {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    list()
        .iter()
        .filter(|p| p.uid == uid)
        .map(|p| {
            std::fs::read_dir(format!("/proc/{}/task", p.pid))
                .map(|d| d.count())
                .unwrap_or(1)
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: i32, ppid: i32, exe: &str) -> Proc {
        Proc {
            pid,
            ppid,
            // SAFETY: getuid cannot fail.
            uid: unsafe { libc::getuid() },
            exe: Some(PathBuf::from(exe)),
        }
    }

    #[test]
    fn a_stray_is_an_engine_no_yewd_owns() {
        let all = vec![
            p(1, 0, "/sbin/launchd"),
            p(100, 1, "/bin/yewd"),            // this yewd
            p(101, 100, "/bin/yewd-yugen"),    // its run
            p(102, 101, "/bin/yewd-yugen"),    // the run's child
            p(200, 1, "/bin/yewd"),            // another yewd
            p(201, 200, "/usr/bin/bwrap"),     // its launcher
            p(202, 201, "/bin/yewd-yugen"),    // its run
            p(300, 1, "/bin/yewd-yugen"),      // detached: adopted by init
            p(400, 1, "/lib/systemd/systemd"), // a reaper of orphans
            p(401, 400, "/bin/yewd-yugen"),    // detached under it
            p(500, 1, "/bin/sh"),
            p(501, 500, "/bin/yewd-yugen"), // started by hand
            p(600, 1, "/bin/ycashd"),
            p(601, 600, "/bin/yewd-yugen"), // a node's prover of the same binary
            p(602, 601, "/bin/yewd-yugen"), // and its child
        ];
        let got = strays(
            &all,
            Path::new("/bin/yewd-yugen"),
            100,
            Path::new("/bin/yewd"),
        );
        assert_eq!(got, vec![300, 401]);
    }

    #[test]
    fn a_replaced_binary_still_names_its_path() {
        assert_eq!(
            strip_deleted(Path::new("/usr/bin/yewd-yugen (deleted)")),
            PathBuf::from("/usr/bin/yewd-yugen")
        );
    }
}
