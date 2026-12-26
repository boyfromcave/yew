// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Engine processes left over from a run (decision record Y-W13 §5.9, M1, and the fifth
//! review round): a process of the engine that made a session of its own after a double fork
//! is in neither the engine's tree nor its process group, so the run's end does not reach it.
//! yewd finds such processes and kills them, once when it starts, before each run and after
//! it, by two rules:
//!
//! - **the path rule** (every platform): a process of this user whose executable is the
//!   engine's and that was orphaned (adopted by the system's first process or a reaper yewd
//!   knows), i.e. no live run (this yewd's or another yewd's) owns it. It catches what an
//!   earlier yewd left. A process that runs another program, or (Linux) hides its executable
//!   (`PR_SET_DUMPABLE` 0), escapes it; on macOS the profile lets the engine run no other
//!   program.
//! - **the descendant rule** (Linux, once yewd is a child subreaper,
//!   [`become_subreaper`]): an orphan of the engine is adopted by yewd itself, so every
//!   descendant of yewd that is not in the tree of a process yewd started
//!   ([`spawned`]: the signer, a live run) is a stray, whatever its program.
//!
//! The sweep stops every match first and then kills them, round after round, until two
//! listings in a row find none (or the bound); each signal goes to the process the listing
//! saw, never to a recycled number (its start time is checked first; on Linux through a
//! pidfd).

use std::path::{Path, PathBuf};

/// One process as the system lists it: its number, its parent's, its user, its executable
/// (`None` when the system does not tell), and its start time (a value that tells two
/// processes of the same number apart: microseconds since the epoch on macOS, clock ticks
/// since boot on Linux).
#[derive(Clone, Debug)]
pub(crate) struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub exe: Option<PathBuf>,
    pub start: u64,
}

/// `PROC_UID_ONLY` of `<libproc.h>`: the processes of one effective user.
#[cfg(target_os = "macos")]
const PROC_UID_ONLY: u32 = 4;

/// The BSD information of `pid`: parent, user, start time.
#[cfg(target_os = "macos")]
fn bsdinfo(pid: i32) -> Option<(i32, u32, u64)> {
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
    (r == sz).then(|| {
        (
            info.pbi_ppid as i32,
            info.pbi_uid,
            info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
        )
    })
}

/// This user's processes.
#[cfg(target_os = "macos")]
pub(crate) fn list() -> Vec<Proc> {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    // SAFETY: a null buffer asks for the size of the list.
    let n = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    let mut pids = vec![0i32; (n.max(0) as usize) / std::mem::size_of::<i32>() + 256];
    // SAFETY: the buffer holds `pids.len()` pids; the call answers how many bytes it wrote.
    let n = unsafe {
        libc::proc_listpids(
            PROC_UID_ONLY,
            uid,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    pids.truncate(n.max(0) as usize / std::mem::size_of::<i32>());
    let mut out = Vec::with_capacity(pids.len());
    for pid in pids.into_iter().filter(|&p| p > 0) {
        let Some((ppid, puid, start)) = bsdinfo(pid) else {
            continue; // gone, or not ours to ask about
        };
        if puid != uid {
            continue;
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
            ppid,
            uid: puid,
            exe,
            start,
        });
    }
    out
}

/// The parent and start time of `pid` from `/proc/<pid>/stat` ("pid (comm) state ppid ...",
/// start time the 22nd field; comm may hold spaces and parentheses).
#[cfg(not(target_os = "macos"))]
fn stat(pid: i32) -> Option<(i32, u64)> {
    let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&st)
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn parse_stat(st: &str) -> Option<(i32, u64)> {
    let rest = &st[st.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // after the comm: state (3), ppid (4), ..., starttime (22)
    Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

/// This user's processes.
#[cfg(not(target_os = "macos"))]
pub(crate) fn list() -> Vec<Proc> {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        // sixth review round, 8: the owner of `/proc/<pid>` is root for a process that is not
        // dumpable (an engine can make itself so): the real uid is read from its status
        let Some(puid) = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|t| status_uid(&t))
        else {
            continue;
        };
        if puid != uid {
            continue;
        }
        let Some((ppid, start)) = stat(pid) else {
            continue;
        };
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| strip_deleted(&p));
        out.push(Proc {
            pid,
            ppid,
            uid: puid,
            exe,
            start,
        });
    }
    out
}

/// The real uid of a process from its `/proc/<pid>/status` ("Uid:\treal\teffective\t...").
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn status_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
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

/// The path rule: the processes of this user whose executable is `engine` and that were
/// **orphaned**: above it, past the processes of the engine itself, is the system's first
/// process or a reaper of orphans (a Linux user manager, `systemd`), never the program that
/// started the run. A process of a live run has its engine's starter there (this yewd,
/// another yewd, a node that runs the same binary as its prover, a launcher, a shell), and is
/// left alone; one whose engine ended under it was adopted, and is a stray. (`my_exe` is not
/// used to decide; a run of this process is found through `me`.)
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

/// The descendant rule (Linux, yewd a child subreaper): every process of `all` whose chain of
/// parents reaches `me` without passing through a process of `kept` (the processes yewd
/// started and has not reaped, by number and start time: the signer, a live run's engine)
/// and that is not one of them. Whatever its program: an orphan of the engine is adopted by
/// yewd, so it is found here even when it runs another binary or hides its executable.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn descendants_astray(all: &[Proc], me: i32, kept: &[(i32, u64)]) -> Vec<i32> {
    let by_pid: std::collections::HashMap<i32, &Proc> = all.iter().map(|p| (p.pid, p)).collect();
    let is_kept = |p: &Proc| kept.contains(&(p.pid, p.start));
    let astray = |p: &Proc| {
        let mut cur = p;
        for _ in 0..4096 {
            if is_kept(cur) {
                return false;
            }
            if cur.ppid == me {
                return true;
            }
            match by_pid.get(&cur.ppid) {
                Some(q) if q.pid != cur.pid => cur = q,
                _ => return false, // not under yewd
            }
        }
        false
    };
    all.iter()
        .filter(|p| p.pid != me && astray(p))
        .map(|p| p.pid)
        .collect()
}

/// The processes yewd started and has not seen gone, by number and start time
/// ([`spawned`]); the descendant rule leaves their trees alone.
static SPAWNED: std::sync::Mutex<Vec<(i32, u64)>> = std::sync::Mutex::new(Vec::new());

/// Set once yewd is a child subreaper ([`become_subreaper`]): the descendant rule applies.
static SUBREAPER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Records a child yewd started (called by `spawn_guarded` while `SPAWN_LOCK` is held for
/// reading, so a sweep, which holds it for writing, never sees the child unrecorded).
pub(crate) fn spawned(pid: u32) {
    if !SUBREAPER.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let pid = pid as i32;
    #[cfg(not(target_os = "macos"))]
    let start = stat(pid).map(|s| s.1);
    #[cfg(target_os = "macos")]
    let start = bsdinfo(pid).map(|s| s.2);
    if let Some(start) = start {
        SPAWNED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((pid, start));
    }
}

/// Linux: makes this process a child subreaper (`PR_SET_CHILD_SUBREAPER`), so an orphan of
/// the engine is adopted by yewd and found by the descendant rule; elsewhere nothing. Called
/// once by the yewd program at its start (not by the library: a program that embeds the
/// façade and starts processes of its own without `spawn_guarded` must not have them taken
/// for strays). True when the rule now applies.
pub(crate) fn become_subreaper() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } == 0 {
            SUBREAPER.store(true, std::sync::atomic::Ordering::SeqCst);
            return true;
        }
    }
    false
}

/// Sends `sig` to the process `p` the listing saw, and to no other: its start time is
/// checked right before (on Linux the signal goes through a pidfd opened first, so a number
/// recycled after the check is not reached either). False when it is gone or another.
fn signal(p: &Proc, sig: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: pidfd_open takes a number and flags; the descriptor is closed below.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p.pid, 0) } as i32;
        if fd >= 0 {
            let same = stat(p.pid).map(|s| s.1) == Some(p.start);
            // SAFETY: a pidfd of this process, a signal number, no siginfo.
            let ok = same
                && unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        fd,
                        sig,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                } == 0;
            // SAFETY: the descriptor opened above.
            unsafe { libc::close(fd) };
            return ok;
        }
    }
    #[cfg(not(target_os = "macos"))]
    let same = stat(p.pid).map(|s| s.1) == Some(p.start);
    #[cfg(target_os = "macos")]
    let same = bsdinfo(p.pid).map(|s| s.2) == Some(p.start);
    // SAFETY: a process of this user that the rules chose, checked to be the one listed.
    same && unsafe { libc::kill(p.pid, sig) } == 0
}

/// The most rounds of a sweep.
const SWEEP_ROUNDS: usize = 100;

/// Kills every stray process of the engine `engine` (all stopped first, so none forks
/// another while the rest are killed), round after round until two listings in a row find
/// none, and answers the numbers of those still there when the bound is reached (`[]`: none
/// is left). Holds `SPAWN_LOCK` for writing throughout, so no child of yewd is started
/// between a listing and its signals.
pub(crate) fn sweep(engine: &Path) -> Vec<i32> {
    let engine = real(engine);
    // SAFETY: getpid cannot fail.
    let me = unsafe { libc::getpid() };
    let my_exe = std::env::current_exe()
        .map(|p| real(&p))
        .unwrap_or_default();
    let descendants = SUBREAPER.load(std::sync::atomic::Ordering::SeqCst);
    let _g = super::SPAWN_LOCK.write().unwrap_or_else(|e| e.into_inner());
    sweep_rounds(
        list,
        |all| {
            let mut pick = strays(all, &engine, me, &my_exe);
            if descendants {
                let kept = {
                    let mut s = SPAWNED.lock().unwrap_or_else(|e| e.into_inner());
                    // a child that is gone (reaped) is no longer recorded
                    s.retain(|k| all.iter().any(|p| (p.pid, p.start) == *k));
                    s.clone()
                };
                for p in descendants_astray(all, me, &kept) {
                    if !pick.contains(&p) {
                        pick.push(p);
                    }
                }
            }
            pick
        },
        |procs| {
            for p in procs {
                signal(p, libc::SIGSTOP);
            }
            for p in procs {
                signal(p, libc::SIGKILL);
            }
            // an orphan adopted by yewd is yewd's to reap (a zombie is listed until it is)
            for p in procs.iter().filter(|p| p.ppid == me) {
                let mut st = 0;
                // SAFETY: a child of this process that no other part of yewd waits for (no
                // recorded spawn is ever picked).
                unsafe { libc::waitpid(p.pid, &mut st, libc::WNOHANG) };
            }
        },
        || std::thread::sleep(std::time::Duration::from_millis(10)),
    )
}

/// The rounds of [`sweep`]: `list` the processes, `pick` the strays among them, `act` on
/// them (stop all, then kill all), `pause`; done after two empty picks in a row, or after
/// [`SWEEP_ROUNDS`] with the last pick still there.
fn sweep_rounds(
    mut list: impl FnMut() -> Vec<Proc>,
    pick: impl Fn(&[Proc]) -> Vec<i32>,
    mut act: impl FnMut(&[&Proc]),
    pause: impl Fn(),
) -> Vec<i32> {
    let mut empty = 0;
    let mut left = Vec::new();
    for _ in 0..SWEEP_ROUNDS {
        let all = list();
        let picked = pick(&all);
        if picked.is_empty() {
            // sixth review round, 8: what an earlier round picked is gone
            left = Vec::new();
            empty += 1;
            if empty >= 2 {
                return Vec::new();
            }
        } else {
            empty = 0;
            let procs: Vec<&Proc> = all.iter().filter(|p| picked.contains(&p.pid)).collect();
            act(&procs);
            left = picked;
        }
        pause();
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
    list().len()
}

/// The number of threads of this user's processes: Linux's `RLIMIT_NPROC` counts threads.
#[cfg(not(target_os = "macos"))]
pub(crate) fn mine() -> usize {
    list()
        .iter()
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
            start: 1000 + pid as u64,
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

    /// Fifth review round, F (2): under yewd as a subreaper, a stray is any descendant of yewd
    /// outside the trees of what yewd started (the signer, a live run), whatever its program
    /// or whether it shows one; a recorded spawn whose number was taken by another process
    /// (another start time) protects nothing.
    #[test]
    fn a_stray_is_any_descendant_of_yewd_outside_the_trees_it_started() {
        let mut hidden = p(105, 100, "/bin/yewd-yugen");
        hidden.exe = None; // PR_SET_DUMPABLE 0: no executable to read
        let mut recycled = p(107, 100, "/bin/yewd-yugen");
        recycled.start = 1; // the number of a recorded spawn, another process
        let all = vec![
            p(1, 0, "/sbin/init"),
            p(100, 1, "/bin/yewd"),          // this yewd (a subreaper)
            p(101, 100, "/bin/yewd-signer"), // its signer
            p(102, 100, "/bin/yewd-yugen"),  // a live run
            p(103, 102, "/bin/yewd-yugen"),  // the run's prover
            p(104, 100, "/bin/sh"),          // adopted: an engine's orphan that ran a shell
            hidden,                          // adopted, its executable hidden
            p(106, 105, "/bin/sleep"),       // and its child
            recycled,
            p(200, 1, "/bin/yewd-yugen"), // another yewd's leftover: not under this yewd
            p(300, 1, "/bin/yewd"),       // another yewd
            p(301, 300, "/bin/yewd-yugen"),
        ];
        let kept = [(101, 1101), (102, 1102), (107, 1107)];
        let mut got = descendants_astray(&all, 100, &kept);
        got.sort();
        assert_eq!(got, vec![104, 105, 106, 107]);
        // yewd as the first process (a container): the same
        let mut all1: Vec<Proc> = all.iter().filter(|q| q.pid != 1).cloned().collect();
        for q in &mut all1 {
            if q.pid == 100 {
                q.pid = 1;
                q.ppid = 0;
            } else if q.ppid == 100 {
                q.ppid = 1;
            }
        }
        let mut got1 = descendants_astray(&all1, 1, &kept);
        got1.sort();
        // 200 and 300 were the first process's children before: now yewd's
        assert_eq!(got1, vec![104, 105, 106, 107, 200, 300, 301]);
    }

    #[test]
    fn a_replaced_binary_still_names_its_path() {
        assert_eq!(
            strip_deleted(Path::new("/usr/bin/yewd-yugen (deleted)")),
            PathBuf::from("/usr/bin/yewd-yugen")
        );
    }

    #[test]
    fn the_parent_and_start_time_are_read_past_a_name_with_parentheses() {
        let st = "4242 (a (b) c) S 17 4242 4242 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 \
                  987654 1000 100";
        assert_eq!(parse_stat(st), Some((17, 987654)));
    }

    /// Fifth review round, F (1): a sweep goes on until two listings in a row find no stray
    /// (fails before: the earlier sweep returned at the first empty listing, so a stray
    /// forked between a kill and that listing, seen only by the next one, survived), stops
    /// every stray of a round before it kills any, and gives up after its bound.
    #[test]
    fn a_sweep_ends_after_two_empty_listings_in_a_row() {
        let listings = [
            vec![],
            vec![p(10, 1, "/e")],
            vec![],
            vec![p(11, 1, "/e")],
            vec![],
            vec![],
        ];
        let mut it = listings.into_iter();
        let mut acted = Vec::new();
        let left = sweep_rounds(
            || it.next().unwrap_or_default(),
            |all| all.iter().map(|q| q.pid).collect(),
            |procs| acted.push(procs.iter().map(|q| q.pid).collect::<Vec<_>>()),
            || {},
        );
        assert_eq!(left, Vec::<i32>::new());
        assert_eq!(acted, vec![vec![10], vec![11]]);
        assert!(it.next().is_none(), "every listing was read");
        // one that never goes: the bound, and its number answered
        let mut rounds = 0;
        let left = sweep_rounds(
            || {
                rounds += 1;
                vec![p(12, 1, "/e"), p(13, 1, "/e")]
            },
            |all| all.iter().map(|q| q.pid).collect(),
            |procs| assert_eq!(procs.len(), 2, "all of a round at once"),
            || {},
        );
        assert_eq!(left, vec![12, 13]);
        assert_eq!(rounds, SWEEP_ROUNDS);
        // sixth review round, 8: the bound reached on an empty listing after a pick answers
        // none left, never the earlier round's pick
        let mut n = 0;
        let left = sweep_rounds(
            || {
                n += 1;
                if n % 2 == 1 {
                    vec![p(14, 1, "/e")]
                } else {
                    vec![]
                }
            },
            |all| all.iter().map(|q| q.pid).collect(),
            |_| {},
            || {},
        );
        assert_eq!(left, Vec::<i32>::new());
    }

    /// Sixth review round, 8: Linux reads a process's uid from its status, not from the owner
    /// of `/proc/<pid>` (root for a process that is not dumpable).
    #[test]
    fn the_uid_is_the_status_lines_real_uid() {
        let st = "Name:\tyewd-yugen\nState:\tS (sleeping)\nUid:\t501\t501\t501\t501\nGid:\t20\t20\t20\t20\n";
        assert_eq!(status_uid(st), Some(501));
        assert_eq!(status_uid("Name:\tx\n"), None);
    }

    /// The real listing and signals: orphaned processes of an engine (a copy of this test
    /// binary at a path of this test's own, sleeping as the sandbox tests' probe, started
    /// through a double fork) are found by the path rule and gone after one sweep. (Not a
    /// copy of a system program: on macOS a killed copy of `/bin/sleep` hangs in its exit.)
    #[test]
    fn orphaned_processes_of_the_engine_are_swept() {
        let d = std::env::temp_dir().join(format!("yw13-orphans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        let eng = d.join("fake-engine");
        // copied by another process: a child another test forks while this process holds the
        // copy open for writing keeps that descriptor until its exec, and the engine's exec
        // then fails with ETXTBSY ("Text file busy")
        let cp = std::process::Command::new("cp")
            .arg(std::env::current_exe().unwrap())
            .arg(&eng)
            .status()
            .unwrap();
        assert!(cp.success());
        let script = format!(
            "for i in 1 2 3 4; do ('{}' sandbox_tests::probe_child yw13probe=sleep=60 \
             --nocapture >/dev/null 2>&1 &) ; done",
            eng.display()
        );
        let st = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .status()
            .unwrap();
        assert!(st.success());
        let count = || {
            list()
                .into_iter()
                .filter(|q| q.exe.as_deref() == Some(eng.as_path()))
                .count()
        };
        for _ in 0..100 {
            if count() == 4 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(count(), 4, "the fake engine's processes run");
        assert_eq!(sweep(&eng), Vec::<i32>::new());
        assert_eq!(count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
