// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! The engine's run as yewd makes it, probed from inside (second review round of Y-W13):
//! the session, the environment, and on macOS the built-in sandbox with the real
//! `sandbox-exec`. The probe is this test binary itself, run as "the engine" through
//! [`run_engine_limited`]: under the profile nothing else may be executed, which is one of
//! the things probed.

use super::*;
use std::collections::BTreeMap;

/// The argument that makes [`probe_child`] act: `yw13probe=<op>=<arg>;<op>=<arg>...`. To the
/// test harness it is a second name filter that matches no test.
const PROBE: &str = "yw13probe=";

/// Not a test of its own: the probe, when this binary is run as the engine by the tests
/// below. Each operation prints one line, `P <op>=<arg><tab><result>`.
#[test]
fn probe_child() {
    let Some(ops) = std::env::args().find_map(|a| a.strip_prefix(PROBE).map(String::from)) else {
        return;
    };
    // the harness has written "test <name> ... " on this line
    println!();
    for op in ops.split(';').filter(|o| !o.is_empty()) {
        let (name, arg) = op.split_once('=').unwrap_or((op, ""));
        println!("P {op}\t{}", probe(name, arg));
    }
}

fn io_word<T>(r: std::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => "denied".into(),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => "refused".into(),
        Err(e) => format!("error:{:?}", e.kind()),
    }
}

#[cfg(target_os = "macos")]
fn mach_lookup(name: &str) -> String {
    extern "C" {
        static bootstrap_port: u32;
        fn bootstrap_look_up(bp: u32, name: *const libc::c_char, sp: *mut u32) -> i32;
    }
    let Ok(n) = std::ffi::CString::new(name) else {
        return "error".into();
    };
    let mut port = 0u32;
    // SAFETY: a NUL-ended name and a port to write; the bootstrap port is the process's own.
    match unsafe { bootstrap_look_up(bootstrap_port, n.as_ptr(), &mut port) } {
        0 => "ok".into(),
        k => format!("denied:{k}"),
    }
}
#[cfg(not(target_os = "macos"))]
fn mach_lookup(_: &str) -> String {
    "none".into()
}

#[cfg(target_os = "macos")]
fn errno_word(r: i32) -> String {
    if r == 0 {
        "ok".into()
    } else {
        io_word::<()>(Err(std::io::Error::last_os_error()))
    }
}

/// A `sysctl` by name (`hw.ncpu`, `kern.hostname`; macOS).
#[cfg(not(target_os = "macos"))]
fn sysctl_name(_: &str) -> String {
    "none".into()
}
#[cfg(target_os = "macos")]
fn sysctl_name(name: &str) -> String {
    let Ok(n) = std::ffi::CString::new(name) else {
        return "error".into();
    };
    let mut v = [0u8; 512];
    let mut l = v.len();
    // SAFETY: the buffer is `l` bytes long; the call writes at most that many.
    errno_word(unsafe {
        libc::sysctlbyname(
            n.as_ptr(),
            v.as_mut_ptr().cast(),
            &mut l,
            std::ptr::null_mut(),
            0,
        )
    })
}

/// A fact of process `who` ("parent" or "self"): its arguments and environment
/// (`KERN_PROCARGS2`), its program's path, its BSD information.
#[cfg(target_os = "macos")]
fn proc_fact(what: &str, who: &str) -> String {
    // SAFETY: plain queries of this process's numbers.
    let pid = unsafe {
        if who == "self" {
            libc::getpid()
        } else {
            libc::getppid()
        }
    };
    let mut buf = vec![0u8; 1 << 20];
    match what {
        "procargs" => {
            let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
            let mut len = buf.len();
            // SAFETY: the buffer is `len` bytes long; sysctl writes at most that many.
            errno_word(unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            })
        }
        "pidpath" => {
            // SAFETY: the buffer is far longer than PROC_PIDPATHINFO_MAXSIZE.
            let k = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), 4096) };
            errno_word(if k > 0 { 0 } else { -1 })
        }
        _ => {
            let sz = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
            // SAFETY: the buffer is far longer than a proc_bsdinfo.
            let k = unsafe {
                libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, buf.as_mut_ptr().cast(), sz)
            };
            errno_word(if k == sz { 0 } else { -1 })
        }
    }
}
#[cfg(not(target_os = "macos"))]
fn proc_fact(_: &str, _: &str) -> String {
    "none".into()
}

/// The machine's process table (`KERN_PROC_ALL`), its size only.
#[cfg(target_os = "macos")]
fn proc_all() -> String {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
    let mut len = 0usize;
    // SAFETY: a null buffer asks for the size only.
    errno_word(unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    })
}
#[cfg(not(target_os = "macos"))]
fn proc_all() -> String {
    "none".into()
}

fn probe(name: &str, arg: &str) -> String {
    use std::io::{BufRead, Write};
    use std::os::fd::FromRawFd;
    match name {
        "fd3" => {
            // SAFETY: descriptor 3 is the key pipe the parent gave this process.
            let f = unsafe { std::fs::File::from_raw_fd(3) };
            let mut l = String::new();
            let _ = std::io::BufReader::new(f).read_line(&mut l);
            l.trim().to_string()
        }
        "write" => io_word(
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(arg)
                .and_then(|mut f| f.write_all(b"x")),
        ),
        "read" => io_word(std::fs::read(arg)),
        "ls" => io_word(std::fs::read_dir(arg).map(|d| d.count())),
        "tmp" => {
            let t = std::env::var("TMPDIR").unwrap_or_default();
            let r = io_word(std::fs::write(std::path::Path::new(&t).join("probe"), b"x"));
            format!("{r}:{t}")
        }
        "exec" => {
            let mut words = arg.split(',');
            let mut c = std::process::Command::new(words.next().unwrap_or(""));
            c.args(words).stdin(std::process::Stdio::null());
            match c.output() {
                Ok(o) => format!(
                    "ok:{}",
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .filter(|l| l.starts_with("P "))
                        .collect::<Vec<_>>()
                        .join("|")
                ),
                Err(e) => io_word::<()>(Err(e)),
            }
        }
        // SAFETY: signal 0 only asks whether a signal could be sent.
        "kill" => match unsafe { libc::kill(libc::getppid(), 0) } {
            0 => "ok".into(),
            _ => io_word::<()>(Err(std::io::Error::last_os_error())),
        },
        "unix" => io_word(std::os::unix::net::UnixStream::connect(arg)),
        "mach" => mach_lookup(arg),
        "tcp" => {
            use std::net::ToSocketAddrs;
            match arg.to_socket_addrs() {
                Err(_) => "noresolve".into(),
                Ok(mut a) => match a.next() {
                    None => "noresolve".into(),
                    Some(a) => io_word(std::net::TcpStream::connect_timeout(
                        &a,
                        std::time::Duration::from_secs(5),
                    )),
                },
            }
        }
        "listen" => io_word(std::net::TcpListener::bind("127.0.0.1:0")),
        "tty" => io_word(std::fs::File::open("/dev/tty")),
        // SAFETY: plain queries of this process's session and groups.
        "sid" => unsafe {
            let me = libc::getpid();
            format!(
                "leader:{} group:{} parents:{}",
                libc::getsid(0) == me,
                libc::getpgrp() == me,
                libc::getpgid(libc::getppid()) == libc::getpgrp()
            )
        },
        "env" => {
            let mut names: Vec<String> = std::env::vars_os()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            names.sort();
            names.join(",")
        }
        // a child that leaves its parent (adopted by init) and stays in the engine's group
        "detach" => {
            // SAFETY: fork; the child forks again and the first child exits at once, so the
            // grandchild is no longer under this process; it only sleeps.
            unsafe {
                let p = libc::fork();
                if p == 0 {
                    let q = libc::fork();
                    if q == 0 {
                        let _ = std::fs::write(arg, libc::getpid().to_string());
                        libc::sleep(60);
                    }
                    libc::_exit(0);
                }
                let mut st = 0;
                libc::waitpid(p, &mut st, 0);
            }
            "ok".into()
        }
        // the same, with a session of its own: out of the engine's tree and its group; it
        // holds the run's standard output and keeps writing a file (Y-W13 §5.9, M1)
        "detachsid" => {
            // SAFETY: fork twice with setsid between; the grandchild only writes and sleeps.
            unsafe {
                let p = libc::fork();
                if p == 0 {
                    libc::setsid();
                    let q = libc::fork();
                    if q == 0 {
                        let _ = std::fs::write(arg, libc::getpid().to_string());
                        for _ in 0..600 {
                            let _ = std::fs::write(format!("{arg}.alive"), b"x");
                            libc::sleep(1);
                        }
                    }
                    libc::_exit(0);
                }
                let mut st = 0;
                libc::waitpid(p, &mut st, 0);
            }
            "ok".into()
        }
        "sleep" => {
            std::thread::sleep(std::time::Duration::from_secs(arg.parse().unwrap_or(1)));
            "ok".into()
        }
        // what the provers' thread pool reads, and threads started
        "par" => match std::thread::available_parallelism() {
            Ok(n) => format!("ok:{n}"),
            Err(e) => io_word::<()>(Err(e)),
        },
        "threads" => {
            let hs: Vec<_> = (0..8u64).map(|i| std::thread::spawn(move || i)).collect();
            let s: u64 = hs.into_iter().map(|h| h.join().unwrap_or(0)).sum();
            format!("ok:{s}")
        }
        "sysctl" => sysctl_name(arg),
        // another process's facts: "parent" (yewd) or "self"
        "procargs" | "pidpath" | "pidinfo" => proc_fact(name, arg),
        "procall" => proc_all(),
        // System V IPC (sixth review round, 9): a segment, a semaphore set, each private and
        // removed at once
        // SAFETY: plain System V calls on objects this probe makes and removes itself.
        "shm" => unsafe {
            let key = 0x5957_0000 + (libc::getpid() & 0xffff);
            let id = libc::shmget(key, 4096, libc::IPC_CREAT | 0o600);
            if id < 0 {
                return io_word::<()>(Err(std::io::Error::last_os_error()));
            }
            let at = libc::shmat(id, std::ptr::null(), 0);
            let r = if at as isize == -1 {
                format!(
                    "created,attach:{}",
                    io_word::<()>(Err(std::io::Error::last_os_error()))
                )
            } else {
                libc::shmdt(at);
                "ok".into()
            };
            libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
            r
        },
        // SAFETY: as above.
        "sem" => unsafe {
            let id = libc::semget(libc::IPC_PRIVATE, 1, libc::IPC_CREAT | 0o600);
            if id >= 0 {
                libc::semctl(id, 0, libc::IPC_RMID);
                "ok".into()
            } else {
                io_word::<()>(Err(std::io::Error::last_os_error()))
            }
        },
        // SAFETY: plain libc calls on a name of this process; the object is unlinked.
        "pshm" => unsafe {
            let name = std::ffi::CString::new(format!("/yw{}", libc::getpid() & 0xffff)).unwrap();
            let fd = libc::shm_open(name.as_ptr(), libc::O_CREAT | libc::O_RDWR, 0o600);
            if fd < 0 {
                return io_word::<()>(Err(std::io::Error::last_os_error()));
            }
            libc::close(fd);
            libc::shm_unlink(name.as_ptr());
            "ok".into()
        },
        // SAFETY: as above.
        "psem" => unsafe {
            let name = std::ffi::CString::new(format!("/yw{}", libc::getpid() & 0xffff)).unwrap();
            let s = libc::sem_open(name.as_ptr(), libc::O_CREAT, 0o600, 1);
            if s == libc::SEM_FAILED {
                return io_word::<()>(Err(std::io::Error::last_os_error()));
            }
            libc::sem_close(s);
            libc::sem_unlink(name.as_ptr());
            "ok".into()
        },
        _ => "unknown".into(),
    }
}

/// Runs this binary as the engine under `wrap`, with the probe operations `ops`; answers
/// each operation's result by its text.
fn run_probe(
    wrap: &EngineWrap,
    tmp: Option<&std::path::Path>,
    limits: EngineLimits,
    ops: &[String],
) -> std::io::Result<BTreeMap<String, String>> {
    let exe = match &wrap.real {
        Some((_, b)) => b.clone(),
        None => std::env::current_exe().unwrap(),
    };
    let args = vec![
        "sandbox_tests::probe_child".to_string(),
        format!("{PROBE}{}", ops.join(";")),
        "--nocapture".into(),
        "--test-threads=1".into(),
    ];
    let (p, a) = command_line(&wrap.words, &exe, args);
    let out = run_engine_limited(
        &p,
        &a,
        b"the-key-line\n",
        limits,
        tmp,
        Some(&exe),
        |_| json!({"ok": null}),
    )?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let got: BTreeMap<String, String> = text
        .lines()
        .filter_map(|l| l.strip_prefix("P "))
        .filter_map(|l| l.split_once('\t'))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert!(
        got.len() == ops.len(),
        "the probe did not answer every operation: {text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(got)
}

/// A short real directory of this test's own (Unix socket names are at most 104 bytes).
fn base(name: &str) -> PathBuf {
    let d = PathBuf::from(format!("/tmp/yw13-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

/// Every engine run, sandbox or not: a session and process group of its own (so no
/// controlling terminal, and yewd is not in "its group"), an environment of the allow-list
/// only, `TMPDIR` its own per-run directory.
#[test]
fn an_engine_run_has_its_own_session_and_a_scrubbed_environment() {
    let b = base("env");
    let t = b.join("t");
    std::fs::create_dir_all(&t).unwrap();
    let got = run_probe(
        &EngineWrap::default(),
        Some(&t),
        EngineLimits::default(),
        &["sid=".into(), "env=".into(), "tmp=".into(), "tty=".into()],
    )
    .unwrap();
    assert_eq!(got["sid="], "leader:true group:true parents:false");
    for name in got["env="].split(',') {
        assert!(
            // (the system's runtime adds `__CF_USER_TEXT_ENCODING` to a process itself)
            name == "TMPDIR"
                || name.starts_with("__CF")
                || ENGINE_ENV.contains(&name)
                || name.starts_with(ENGINE_ENV_PREFIX),
            "the engine was given {name}"
        );
    }
    // cargo sets these for a test run; the engine sees neither
    if std::env::var_os("CARGO_MANIFEST_DIR").is_some() {
        assert!(!got["env="].contains("CARGO"));
    }
    assert_eq!(got["tmp="], format!("ok:{}", t.display()));
    assert!(t.join("probe").is_file());
    assert_ne!(got["tty="], "ok", "the engine has a controlling terminal");
    let _ = std::fs::remove_dir_all(&b);
}

/// Second review round, lower item: a child of the engine that detaches (its parent exits,
/// init adopts it) is not found by walking the engine's children; it is still in the
/// engine's process group and ends with the run, at the time limit and at a normal exit.
#[test]
fn a_detached_child_of_the_engine_ends_with_the_run() {
    let b = base("detach");
    let gone = |pidf: &std::path::Path| {
        let pid: i32 = std::fs::read_to_string(pidf)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        (0..100).any(|_| {
            // SAFETY: signal 0 only checks that the process exists.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            if alive {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            !alive
        })
    };
    // a normal exit of the engine
    let p1 = b.join("one.pid");
    run_probe(
        &EngineWrap::default(),
        None,
        EngineLimits::default(),
        &[format!("detach={}", p1.display()), "sleep=1".into()],
    )
    .unwrap();
    assert!(gone(&p1), "a detached child outlived a finished run");
    // the time limit
    let p2 = b.join("two.pid");
    let limits = EngineLimits {
        timeout: std::time::Duration::from_secs(2),
        ..EngineLimits::default()
    };
    let e = run_probe(
        &EngineWrap::default(),
        None,
        limits,
        &[format!("detach={}", p2.display()), "sleep=60".into()],
    )
    .unwrap_err();
    assert!(e.to_string().contains("ran past"), "{e}");
    assert!(gone(&p2), "a detached child outlived a stopped run");
    // a double fork with a session of its own between (third review round, M1): out of the
    // tree and the group, holding the run's standard output; the run still ends at once
    for (name, secs, limit) in [("three.pid", 1, 60), ("four.pid", 60, 2)] {
        let p3 = b.join(name);
        let t = std::time::Instant::now();
        let limits = EngineLimits {
            timeout: std::time::Duration::from_secs(limit),
            ..EngineLimits::default()
        };
        let r = run_probe(
            &EngineWrap::default(),
            None,
            limits,
            &[
                format!("detachsid={}", p3.display()),
                format!("sleep={secs}"),
            ],
        );
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "the run waited {:?} for a detached session",
            t.elapsed()
        );
        if limit == 2 {
            assert!(r.unwrap_err().to_string().contains("ran past"));
        } else {
            r.unwrap();
        }
        assert!(
            gone(&p3),
            "a child with a session of its own outlived the run"
        );
    }
    let _ = std::fs::remove_dir_all(&b);
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn have_sandbox() -> bool {
        let ok = std::path::Path::new(SANDBOX_EXEC).is_file();
        if !ok {
            eprintln!("skipped: no sandbox-exec on this machine");
        }
        ok
    }

    /// The real user's home (the password database's, not `$HOME`).
    fn real_home() -> PathBuf {
        // SAFETY: getpwuid answers a pointer to static storage or null; read at once.
        unsafe {
            let pw = libc::getpwuid(libc::getuid());
            assert!(!pw.is_null());
            PathBuf::from(
                std::ffi::CStr::from_ptr((*pw).pw_dir)
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }

    /// A harmless application bundle: started, it writes `marker`.
    fn probe_app(dir: &std::path::Path, marker: &std::path::Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let app = dir.join("Yw13Probe.app");
        let mac = app.join("Contents/MacOS");
        std::fs::create_dir_all(&mac).unwrap();
        std::fs::write(
            app.join("Contents/Info.plist"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>CFBundleExecutable</key><string>probe</string>\
             <key>CFBundleIdentifier</key><string>team.ycash.yewd.test.sandboxprobe</string>\
             <key>CFBundlePackageType</key><string>APPL</string>\
             <key>LSUIElement</key><true/></dict></plist>\n",
        )
        .unwrap();
        let exe = mac.join("probe");
        std::fs::write(
            &exe,
            format!("#!/bin/sh\necho ran > '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        app
    }

    /// The built-in profile is an allow-list (second review round, item 1; the first
    /// profile denied a list over "allow default", and a sandboxed process started an
    /// application outside the sandbox with `/usr/bin/open`). With the real `sandbox-exec`,
    /// through the façade's own run: the engine has its key line, its directory, its
    /// temporary directory, its own binary (the provers) and the one TCP port named; it has
    /// no other file, no other program, no Mach service, no Unix socket, no other port, no
    /// listening socket, no signal to yewd.
    #[test]
    fn the_built_in_sandbox_is_an_allow_list() {
        if !have_sandbox() {
            return;
        }
        let b = base("sb");
        let (net, dir, out) = (b.join("regtest"), b.join("regtest/yugen"), b.join("out"));
        std::fs::create_dir_all(net.join("signer")).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(net.join("signer/seed.json"), "secret").unwrap();
        std::fs::write(net.join("yugen-intents.json"), "{}").unwrap();
        // a file of the user's outside the home directory, in the user's temporary directory
        let user_tmp = std::env::temp_dir().join(format!("yw13-user-{}", std::process::id()));
        std::fs::write(&user_tmp, "clip").unwrap();
        let marker = out.join("app-ran");
        let app = probe_app(&out, &marker);
        let named = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (pn, po) = (
            named.local_addr().unwrap().port(),
            other.local_addr().unwrap().port(),
        );
        let exe = std::env::current_exe().unwrap();
        let wrap = engine_wrap(&[], None, &dir, &exe, &[format!("127.0.0.1:{pn}")]).unwrap();
        let (dir, exe) = wrap.real.clone().unwrap();
        let tmp = RunTmp::new(&dir).unwrap();
        let socks = [dir.join("d.sock"), net.join("n.sock"), out.join("o.sock")];
        let listeners: Vec<UnixListener> = socks
            .iter()
            .map(|p| UnixListener::bind(p).unwrap())
            .collect();
        let shared = format!("/Users/Shared/yw13-probe-{}", std::process::id());
        let slash_tmp = format!("/tmp/yw13-probe-{}", std::process::id());
        let var_tmp = format!("/private/var/tmp/yw13-probe-{}", std::process::id());
        let home = real_home();
        let mut allowed = vec![
            "fd3=".to_string(),
            format!("write={}", dir.join("w").display()),
            format!("read={}", dir.join("w").display()),
            "tmp=".into(),
            // the provers: the engine's own binary, and it is sandboxed too
            format!(
                "exec={},sandbox_tests::probe_child,{PROBE}write={},--nocapture",
                exe.display(),
                slash_tmp
            ),
            format!("tcp=127.0.0.1:{pn}"),
        ];
        let mut denied = vec![
            format!("read={}", net.join("signer/seed.json").display()),
            format!("write={}", net.join("yugen-intents.json").display()),
            format!("ls={}", net.display()),
            format!("write={slash_tmp}"),
            format!("write={shared}"),
            format!("write={var_tmp}"),
            format!("read={}", user_tmp.display()),
            format!("ls={}", home.display()),
            "ls=/Volumes".into(),
            "read=/private/etc/passwd".into(),
            // yewd's own binaries and the user's: not writable, wherever they are
            format!("write={}", exe.display()),
            "exec=/bin/sh,-c,true".into(),
            "exec=/usr/bin/pbpaste".into(),
            format!("exec=/usr/bin/open,-g,-n,{}", app.display()),
            "kill=parent".into(),
            "mach=com.apple.coreservices.launchservicesd".into(),
            "mach=com.apple.lsd.mapdb".into(),
            "mach=com.apple.pasteboard.1".into(),
            "mach=com.apple.SecurityServer".into(),
            "mach=com.apple.windowserver.active".into(),
            format!("tcp=127.0.0.1:{po}"),
            "listen=".into(),
            "tty=".into(),
        ];
        denied.extend(socks.iter().map(|p| format!("unix={}", p.display())));
        let mut ops = allowed.clone();
        ops.extend(denied.iter().cloned());
        // no name is resolved unless a host was given by name
        ops.push(format!("tcp=localhost:{pn}"));
        let got = run_probe(&wrap, Some(&tmp.0), EngineLimits::default(), &ops).unwrap();
        assert_eq!(got["fd3="], "the-key-line");
        allowed.remove(0);
        let own_exec = allowed.remove(3);
        assert_eq!(got["tmp="], format!("ok:{}", tmp.0.display()));
        allowed.remove(2);
        for a in &allowed {
            assert_eq!(got[a], "ok", "{a}");
        }
        // the engine ran its own binary, and that child was refused /tmp as well
        assert_eq!(
            got[&own_exec],
            format!("ok:P write={slash_tmp}\tdenied"),
            "{own_exec}"
        );
        for d in &denied {
            assert!(
                got[d] == "denied" || got[d].starts_with("denied:"),
                "{d}: {}",
                got[d]
            );
        }
        assert_eq!(got[&format!("tcp=localhost:{pn}")], "noresolve");
        // nothing arrived, nothing was written, nothing was started
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(!marker.exists(), "the application ran outside the sandbox");
        for (l, p) in listeners.iter().zip(&socks) {
            l.set_nonblocking(true).unwrap();
            assert!(
                l.accept().is_err(),
                "a connection arrived at {}",
                p.display()
            );
        }
        for p in [&shared, &slash_tmp, &var_tmp] {
            assert!(!std::path::Path::new(p).exists(), "{p} was written");
        }
        assert_eq!(
            std::fs::read_to_string(net.join("yugen-intents.json")).unwrap(),
            "{}"
        );
        // the control: without the sandbox the same probes connect, read and run, so the
        // refusals above are the profile's (the application is not started here: that
        // would register it with LaunchServices)
        let control = run_probe(
            &EngineWrap::default(),
            None,
            EngineLimits::default(),
            &[
                format!("unix={}", socks[2].display()),
                format!("read={}", user_tmp.display()),
                "exec=/bin/sh,-c,true".into(),
                "kill=parent".into(),
                format!("tcp=127.0.0.1:{po}"),
            ],
        )
        .unwrap();
        for (k, v) in &control {
            assert!(v.starts_with("ok"), "the probe itself fails: {k} {v}");
        }
        drop(tmp);
        let _ = std::fs::remove_file(&user_tmp);
        let _ = std::fs::remove_dir_all(&b);
    }

    /// Fifth review round, D: under the profile the engine reads no other process's facts:
    /// not yewd's arguments and environment (`KERN_PROCARGS2`: a password or a phrase on a
    /// command line), not the process table (`KERN_PROC_ALL`), not a program path or BSD
    /// information of another process, and no `sysctl` outside `hw.`; it still reads the
    /// processor count, starts threads, and runs its own binary as a child that does the
    /// same (the provers). Fails before: `sysctl-read` was whole and `KERN_PROCARGS2` of the
    /// parent answered.
    #[test]
    fn the_built_in_sandbox_hides_other_processes_and_keeps_the_processor_count() {
        if !have_sandbox() {
            return;
        }
        let b = base("pinfo");
        let dir = b.join("regtest/yugen");
        let exe = std::env::current_exe().unwrap();
        let wrap = engine_wrap(&[], None, &dir, &exe, &[]).unwrap();
        let (_, rexe) = wrap.real.clone().unwrap();
        let hidden = [
            "procargs=parent",
            "procall=",
            "pidpath=parent",
            "pidinfo=parent",
            "sysctl=kern.hostname",
            "sysctl=kern.boottime",
            "sysctl=vm.loadavg",
        ];
        let kept = [
            "procargs=self",
            "sysctl=hw.ncpu",
            "sysctl=hw.physicalcpu",
            "sysctl=hw.pagesize",
            "threads=",
        ];
        // the engine's own binary as its child (one operation each: ';' separates the
        // parent's operations)
        let child = |op: &str| {
            format!(
                "exec={},sandbox_tests::probe_child,{PROBE}{op},--nocapture",
                rexe.display()
            )
        };
        let children = [child("par="), child("threads="), child("procargs=parent")];
        let mut ops: Vec<String> = hidden.iter().chain(&kept).map(|s| s.to_string()).collect();
        ops.push("par=".into());
        ops.extend(children.iter().cloned());
        let got = run_probe(&wrap, None, EngineLimits::default(), &ops).unwrap();
        // the control: the same probes without the sandbox all answer
        let control =
            run_probe(&EngineWrap::default(), None, EngineLimits::default(), &ops).unwrap();
        for h in hidden {
            assert!(
                control[h].starts_with("ok"),
                "the probe itself fails: {h} {}",
                control[h]
            );
            assert_eq!(got[h], "denied", "{h}");
        }
        for k in kept {
            assert!(got[k].starts_with("ok"), "{k}: {}", got[k]);
        }
        assert_eq!(got["threads="], "ok:28");
        assert_eq!(got["par="], control["par="], "the processor count");
        // the child of the engine's own binary: sandboxed as well, with its threads
        assert_eq!(got[&children[0]], format!("ok:P par=\t{}", control["par="]));
        assert_eq!(got[&children[1]], "ok:P threads=\tok:28");
        assert_eq!(got[&children[2]], "ok:P procargs=parent\tdenied");
        let _ = std::fs::remove_dir_all(&b);
    }

    /// Sixth review round, 9: System V IPC under the profile. The profile denies `ipc-sysv*`
    /// by name; macOS's sandbox mediates attaching a shared memory segment (refused) but not
    /// creating one nor semaphores: this test pins that down, so a change either way shows.
    /// Without the profile all of it works (the control).
    #[test]
    fn the_built_in_sandbox_refuses_system_v_shared_memory_and_states_what_it_cannot_refuse() {
        if !have_sandbox() {
            return;
        }
        assert!(SANDBOX_PROFILE.contains("(deny ipc-sysv*)"));
        let b = base("sysv");
        let dir = b.join("regtest/yugen");
        let exe = std::env::current_exe().unwrap();
        let wrap = engine_wrap(&[], None, &dir, &exe, &[]).unwrap();
        let ops: Vec<String> = ["shm=", "sem="].iter().map(|s| s.to_string()).collect();
        let got = run_probe(&wrap, None, EngineLimits::default(), &ops).unwrap();
        let control =
            run_probe(&EngineWrap::default(), None, EngineLimits::default(), &ops).unwrap();
        assert_eq!(control["shm="], "ok", "the probe itself");
        assert_eq!(control["sem="], "ok", "the probe itself");
        // a segment cannot be attached (no shared memory with another process)
        assert_eq!(got["shm="], "created,attach:denied", "{got:?}");
        // a residual the profile cannot close (decision record §5.11, the guide)
        assert_eq!(
            got["sem="], "ok",
            "macOS now mediates semget: update the residual"
        );
        let _ = std::fs::remove_dir_all(&b);
    }

    /// Seventh review round, D: POSIX IPC under the profile (`(deny ipc-posix*)`, and
    /// `deny default` before it): a named shared memory object (`shm_open`) and a named
    /// semaphore (`sem_open`) cannot be created by the engine; without the profile both work
    /// (the control). Unlike System V semaphores, macOS mediates both.
    #[test]
    fn the_built_in_sandbox_refuses_posix_shared_memory_and_semaphores() {
        if !have_sandbox() {
            return;
        }
        assert!(SANDBOX_PROFILE.contains("(deny ipc-posix*)"));
        let b = base("posixipc");
        let dir = b.join("regtest/yugen");
        let exe = std::env::current_exe().unwrap();
        let wrap = engine_wrap(&[], None, &dir, &exe, &[]).unwrap();
        let ops: Vec<String> = ["pshm=", "psem="].iter().map(|s| s.to_string()).collect();
        let got = run_probe(&wrap, None, EngineLimits::default(), &ops).unwrap();
        let control =
            run_probe(&EngineWrap::default(), None, EngineLimits::default(), &ops).unwrap();
        assert_eq!(control["pshm="], "ok", "the probe itself");
        assert_eq!(control["psem="], "ok", "the probe itself");
        assert_eq!(got["pshm="], "denied", "{got:?}");
        assert_eq!(got["psem="], "denied", "{got:?}");
        let _ = std::fs::remove_dir_all(&b);
    }

    /// A mailbox host given by name: the resolver's socket is allowed then, and only then.
    #[test]
    fn the_built_in_sandbox_resolves_names_only_for_named_hosts() {
        if !have_sandbox() {
            return;
        }
        let b = base("dns");
        let dir = b.join("regtest/yugen");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let exe = std::env::current_exe().unwrap();
        let wrap = engine_wrap(&[], None, &dir, &exe, &[format!("localhost:{port}")]).unwrap();
        assert!(wrap.words.contains(&"DNS=1".to_string()));
        let got = run_probe(
            &wrap,
            None,
            EngineLimits::default(),
            &[
                format!("tcp=localhost:{port}"),
                "mach=com.apple.pasteboard.1".into(),
            ],
        )
        .unwrap();
        // resolved and let through (the name's first address may be ::1, where nothing
        // listens: a refusal by the peer, not by the sandbox)
        let r = &got[&format!("tcp=localhost:{port}")];
        assert!(r == "ok" || r == "refused", "{r}");
        assert!(got["mach=com.apple.pasteboard.1"].starts_with("denied"));
        let _ = std::fs::remove_dir_all(&b);
    }

    /// The profile's paths are real paths, found by yewd: a data directory with a space in
    /// its name, behind a symbolic link, or named through the data volume's firmlink
    /// (`/System/Volumes/Data/...`) is written by the engine; the file beside it is not read.
    #[test]
    fn the_built_in_sandbox_takes_any_spelling_of_the_data_directory() {
        if !have_sandbox() {
            return;
        }
        let b = base("paths");
        let exe = std::env::current_exe().unwrap();
        let spaced = b.join("my wallet/regtest/yugen");
        std::fs::create_dir_all(&spaced).unwrap();
        let link = b.join("link");
        std::os::unix::fs::symlink(b.join("my wallet"), &link).unwrap();
        let firm = PathBuf::from(format!("/System/Volumes/Data{}", spaced.display()));
        std::fs::write(b.join("my wallet/regtest/seed"), "secret").unwrap();
        for named in [spaced.clone(), link.join("regtest/yugen"), firm] {
            if !named.is_dir() {
                eprintln!("skipped: {} is not there", named.display());
                continue;
            }
            let wrap = engine_wrap(&[], None, &named, &exe, &[]).unwrap();
            let (real, _) = wrap.real.clone().unwrap();
            assert_eq!(real, spaced.canonicalize().unwrap(), "{}", named.display());
            let ops = [
                format!("write={}", real.join("w").display()),
                format!("read={}", b.join("my wallet/regtest/seed").display()),
                // no network at all without a destination
                "tcp=127.0.0.1:9".to_string(),
            ];
            let got = run_probe(&wrap, None, EngineLimits::default(), &ops).unwrap();
            assert_eq!(got[&ops[0]], "ok", "{}", named.display());
            assert_eq!(got[&ops[1]], "denied");
            assert_eq!(got[&ops[2]], "denied");
        }
        let _ = std::fs::remove_dir_all(&b);
    }
}
