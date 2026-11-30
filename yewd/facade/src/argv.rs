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

/// Overwrites the value of every secret option in this process's own arguments with zero
/// bytes, in every form yewd's own parser accepts (`-name=value`, `--name=value`, white space
/// around the name, and a value left to the next word): what `ps` and the other processes
/// see; Rust's own copy, already parsed, is not touched. The options found, `None` when this
/// platform does not let a process reach its argument area (then nothing was changed; on
/// Linux the area is reached through glibc only). The mechanism: `yewd_proto::argv`.
pub fn scrub_secrets() -> Option<Vec<&'static str>> {
    yewd_proto::argv::scrub(&SECRET_OPTIONS)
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
            // the forms with white space and with the value in the next word
            .arg(format!("-rpcpassword ={SECRET}"))
            .args(["-backendrpcpassword", SECRET])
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
    fn the_forms_yewds_parser_accepts_are_the_forms_erased() {
        use crate::config::Args;
        // each form, as yewd parses it, sets rpcpassword; the scrub finds each
        for w in [
            "-rpcpassword=v",
            "--rpcpassword=v",
            "-rpcpassword =v",
            "- rpcpassword = v",
        ] {
            let a = Args::from_cli([w.to_string()]).unwrap();
            assert_eq!(a.get("rpcpassword"), Some("v"), "{w}");
            let e = yewd_proto::argv::erasures(&[b"yewd", w.as_bytes()], &SECRET_OPTIONS);
            assert_eq!(e.len(), 1, "{w}");
            assert_eq!(w.as_bytes()[e[0].1..].trim_ascii(), b"v", "{w}");
        }
    }
}
