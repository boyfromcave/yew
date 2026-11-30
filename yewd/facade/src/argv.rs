// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Secrets on yewd's own command line (decision record Y-W13 §5.9, M2). Any process of the
//! same user (and on most systems of every user) reads a process's arguments: `ps`, macOS's
//! `KERN_PROCARGS2`, Linux's `/proc/<pid>/cmdline`. The Yugen engine runs as yewd's user, so
//! a password given as `-rpcpassword=` or `-backendrpcpassword=` was readable by it. yewd
//! overwrites the value in its own argument area as soon as it has parsed it (the bytes the
//! system shows), and says loudly that the value was exposed until then and belongs in the
//! configuration file or a cookie. Another process's arguments (a node started with
//! `-rpcpassword=`) are not yewd's to change.

/// The options whose values are secrets.
pub const SECRET_OPTIONS: [&str; 2] = ["rpcpassword", "backendrpcpassword"];

/// The process's own `argc` and `argv`, as the system keeps them (the area other processes
/// read).
#[cfg(target_os = "macos")]
fn raw_argv() -> Option<(usize, *mut *mut libc::c_char)> {
    extern "C" {
        fn _NSGetArgc() -> *mut libc::c_int;
        fn _NSGetArgv() -> *mut *mut *mut libc::c_char;
    }
    // SAFETY: both return pointers to the process's own static argc/argv.
    unsafe {
        let c = _NSGetArgc();
        let v = _NSGetArgv();
        if c.is_null() || v.is_null() || (*v).is_null() {
            return None;
        }
        Some((*c as usize, *v))
    }
}

#[cfg(target_os = "linux")]
static ARGV: std::sync::atomic::AtomicPtr<*mut libc::c_char> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(target_os = "linux")]
static ARGC: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// glibc and musl pass `argc, argv, envp` to the functions of `.init_array`: the argument
/// strings the kernel placed, which `/proc/<pid>/cmdline` reads.
#[cfg(target_os = "linux")]
#[used]
#[link_section = ".init_array"]
static ARGV_INIT: extern "C" fn(libc::c_int, *mut *mut libc::c_char, *mut *mut libc::c_char) = {
    extern "C" fn keep(argc: libc::c_int, argv: *mut *mut libc::c_char, _: *mut *mut libc::c_char) {
        ARGC.store(argc.max(0) as usize, std::sync::atomic::Ordering::SeqCst);
        ARGV.store(argv, std::sync::atomic::Ordering::SeqCst);
    }
    keep
};

#[cfg(target_os = "linux")]
fn raw_argv() -> Option<(usize, *mut *mut libc::c_char)> {
    let v = ARGV.load(std::sync::atomic::Ordering::SeqCst);
    (!v.is_null()).then(|| (ARGC.load(std::sync::atomic::Ordering::SeqCst), v))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn raw_argv() -> Option<(usize, *mut *mut libc::c_char)> {
    None
}

/// The option an argument sets a secret of: `-name=value` or `--name=value`, `name` one of
/// [`SECRET_OPTIONS`]; the offset of its value.
pub fn secret_value_at(arg: &[u8]) -> Option<(&'static str, usize)> {
    let a = arg.strip_prefix(b"-")?;
    let a = a.strip_prefix(b"-").unwrap_or(a);
    let dashes = arg.len() - a.len();
    SECRET_OPTIONS.iter().find_map(|n| {
        let rest = a.strip_prefix(n.as_bytes())?;
        rest.starts_with(b"=").then_some((*n, dashes + n.len() + 1))
    })
}

/// Overwrites the value of every secret option in this process's own arguments with zero
/// bytes (what `ps` and the other processes see; Rust's own copy, already parsed, is not
/// touched). The options found, `None` when this platform does not let a process reach its
/// argument area (then nothing was changed).
pub fn scrub_secrets() -> Option<Vec<&'static str>> {
    let (argc, argv) = raw_argv()?;
    let mut found = Vec::new();
    for i in 1..argc {
        // SAFETY: argv holds argc pointers to NUL-ended strings the process owns; the bytes
        // after the '=' up to the NUL are overwritten in place, never past it.
        unsafe {
            let p = *argv.add(i);
            if p.is_null() {
                continue;
            }
            let len = libc::strlen(p);
            let s = std::slice::from_raw_parts_mut(p.cast::<u8>(), len);
            if let Some((name, at)) = secret_value_at(s) {
                for b in &mut s[at..] {
                    std::ptr::write_volatile(b, 0);
                }
                found.push(name);
            }
        }
    }
    Some(found)
}

/// The warning for secrets found on the command line.
pub fn warning(found: &[&str], scrubbed: bool) -> String {
    let names: Vec<String> = found.iter().map(|n| format!("-{n}")).collect();
    format!(
        "yewd: WARNING: {} given on the command line: until yewd {} it, any process that lists \
         processes could read it (the Yugen engine runs as this user). Put it in yewd.conf (mode \
         0600) or use the cookie (-backendrpccookiefile; no -rpcpassword), and change this password",
        names.join(" and "),
        if scrubbed {
            "erased it from its arguments a moment after it started,"
        } else {
            "exits (this system does not let it erase its arguments)"
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "yw13-argv-secret-4cd1";

    /// Not a test of its own: run by the test below as a child with a secret option after
    /// `--`, it erases it, says so and waits to be read.
    #[test]
    fn scrub_probe() {
        if std::env::var_os("YW13_ARGV_PROBE").is_none() {
            return;
        }
        let found = scrub_secrets();
        println!("\nSCRUBBED {found:?}");
        std::thread::sleep(std::time::Duration::from_secs(20));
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

    /// Third review round, M2: a password given on yewd's command line is erased from the
    /// argument area other processes read (the engine, of the same user, among them).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_password_on_the_command_line_is_erased_from_what_other_processes_read() {
        use std::io::BufRead;
        let mut c = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "argv::tests::scrub_probe",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "--",
            ])
            .arg(format!("-rpcpassword={SECRET}"))
            .arg(format!("--backendrpcpassword={SECRET}"))
            .env_clear()
            .env("YW13_ARGV_PROBE", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = c.id() as i32;
        let mut line = String::new();
        let mut r = std::io::BufReader::new(c.stdout.take().unwrap());
        while !line.contains("SCRUBBED") {
            line.clear();
            if r.read_line(&mut line).unwrap() == 0 {
                break;
            }
        }
        let shown = shown_args(pid);
        let _ = c.kill();
        let _ = c.wait();
        assert!(line.contains("rpcpassword"), "{line}");
        let text = String::from_utf8_lossy(&shown);
        assert!(text.contains("-rpcpassword="), "the option itself stays");
        assert!(
            !text.contains(SECRET),
            "the password is still readable: {text}"
        );
    }

    #[test]
    fn the_secret_options_are_found_with_one_or_two_dashes() {
        assert_eq!(
            secret_value_at(b"-rpcpassword=abc"),
            Some(("rpcpassword", 13))
        );
        assert_eq!(
            secret_value_at(b"--backendrpcpassword=x"),
            Some(("backendrpcpassword", 21))
        );
        assert_eq!(secret_value_at(b"-rpcpasswordx=1"), None);
        assert_eq!(secret_value_at(b"-rpcuser=u"), None);
        assert_eq!(secret_value_at(b"rpcpassword=x"), None);
    }
}
