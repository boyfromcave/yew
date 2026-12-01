// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

//! Secrets on a process's own command line (decision record Y-W13 §5.9, M2), for yewd and
//! yewd-signer alike. Any process of the same user (and on most systems of every user) reads
//! a process's arguments: `ps`, macOS's `KERN_PROCARGS2`, Linux's `/proc/<pid>/cmdline`. A
//! process overwrites the values of its secret options in its own argument area (the bytes
//! the system shows) once it has parsed them; the caller says loudly that the value was
//! exposed until then. Another process's arguments are not this process's to change.
//!
//! Call [`scrub`] only **after** the arguments are parsed: Rust's `std::env::args` reads the
//! same area on macOS and on Linux, so a scrub before the parse would hide the value from the
//! program itself.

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

#[cfg(all(target_os = "linux", target_env = "gnu"))]
static ARGV: std::sync::atomic::AtomicPtr<*mut libc::c_char> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(all(target_os = "linux", target_env = "gnu"))]
static ARGC: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// glibc (and glibc only: musl calls the functions of `.init_array` with no arguments, so
/// reading them there is undefined) passes `argc, argv, envp` to the functions of
/// `.init_array`: the argument strings the kernel placed, which `/proc/<pid>/cmdline` reads.
/// Rust's standard library takes its own `argv` the same way on glibc.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[used]
#[link_section = ".init_array"]
static ARGV_INIT: extern "C" fn(libc::c_int, *mut *mut libc::c_char, *mut *mut libc::c_char) = {
    extern "C" fn keep(argc: libc::c_int, argv: *mut *mut libc::c_char, _: *mut *mut libc::c_char) {
        ARGC.store(argc.max(0) as usize, std::sync::atomic::Ordering::SeqCst);
        ARGV.store(argv, std::sync::atomic::Ordering::SeqCst);
    }
    keep
};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn raw_argv() -> Option<(usize, *mut *mut libc::c_char)> {
    let v = ARGV.load(std::sync::atomic::Ordering::SeqCst);
    (!v.is_null()).then(|| (ARGC.load(std::sync::atomic::Ordering::SeqCst), v))
}

/// Elsewhere (musl among them) a process cannot reach its argument area this way.
#[cfg(not(any(target_os = "macos", all(target_os = "linux", target_env = "gnu"))))]
fn raw_argv() -> Option<(usize, *mut *mut libc::c_char)> {
    None
}

/// Where the secret is in one argument word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretAt {
    /// The option (one of the names asked for).
    pub name: &'static str,
    /// The offset of its value in the word (the word's length when the value is not in it).
    pub at: usize,
    /// The value may be the next word: the option was given with no `=`, or with an empty
    /// value (`-rpcpassword`, `-rpcpassword=`, `-rpcpassword =`), and a parser that takes the
    /// value from the next word would read it there. The next word is erased whole.
    pub next: bool,
}

/// The option of `names` an argument sets, in every form a parser of `-name=value` options
/// that trims the name and the value accepts: one or two dashes, white space around the
/// name (`-rpcpassword =x`, `- rpcpassword=x`, one shell word), and the forms that leave the
/// value to the next word.
pub fn secret_at(arg: &[u8], names: &[&'static str]) -> Option<SecretAt> {
    let a = arg.strip_prefix(b"-")?;
    let a = a.strip_prefix(b"-").unwrap_or(a);
    let dashes = arg.len() - a.len();
    let (name, at, rest) = match a.iter().position(|&b| b == b'=') {
        Some(i) => (&a[..i], dashes + i + 1, &a[i + 1..]),
        None => (a, arg.len(), &a[a.len()..]),
    };
    let name = trim(name);
    let n = names.iter().find(|n| n.as_bytes() == name)?;
    Some(SecretAt {
        name: n,
        at,
        next: trim(rest).is_empty(),
    })
}

/// White space trimmed off both ends, as `str::trim` (Unicode white space for UTF-8 text).
fn trim(b: &[u8]) -> &[u8] {
    match std::str::from_utf8(b) {
        Ok(s) => s.trim().as_bytes(),
        Err(_) => b.trim_ascii(),
    }
}

/// What [`scrub_words`] erases in `words`: per word, the offset from which it is zeroed.
pub fn erasures(words: &[&[u8]], names: &[&'static str]) -> Vec<(usize, usize, &'static str)> {
    let mut out = Vec::new();
    let mut i = 1;
    while i < words.len() {
        if let Some(s) = secret_at(words[i], names) {
            out.push((i, s.at, s.name));
            if s.next && i + 1 < words.len() {
                out.push((i + 1, 0, s.name));
                i += 1;
            }
        }
        i += 1;
    }
    out
}

/// Overwrites the value of every option of `names` in this process's own arguments with zero
/// bytes (what `ps` and the other processes see; Rust's own copy, already parsed, is not
/// touched). The options found, once per occurrence; `None` when this platform does not let a
/// process reach its argument area (then nothing was changed).
pub fn scrub(names: &[&'static str]) -> Option<Vec<&'static str>> {
    let (argc, argv) = raw_argv()?;
    // SAFETY: argv holds argc pointers to NUL-ended strings the process owns; each slice is
    // the string's bytes up to (not including) its NUL.
    let words: Vec<&mut [u8]> = (0..argc)
        .map(|i| unsafe {
            let p = *argv.add(i);
            if p.is_null() {
                &mut [][..]
            } else {
                std::slice::from_raw_parts_mut(p.cast::<u8>(), libc::strlen(p))
            }
        })
        .collect();
    Some(scrub_words(words, names))
}

/// [`scrub`] over the given words (the first is the program's name and never erased).
pub fn scrub_words(mut words: Vec<&mut [u8]>, names: &[&'static str]) -> Vec<&'static str> {
    let todo = {
        let view: Vec<&[u8]> = words.iter().map(|w| &**w).collect();
        erasures(&view, names)
    };
    let mut found = Vec::new();
    for (i, at, name) in todo {
        for b in &mut words[i][at..] {
            // SAFETY: a byte of a live mutable slice.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        if at > 0 || found.last() != Some(&name) {
            found.push(name);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: [&str; 2] = ["rpcpassword", "backendrpcpassword"];

    #[test]
    fn the_secret_options_are_found_in_every_form_a_trimming_parser_accepts() {
        let s = |a: &str| secret_at(a.as_bytes(), &N).map(|s| (s.name, s.at, s.next));
        assert_eq!(s("-rpcpassword=abc"), Some(("rpcpassword", 13, false)));
        assert_eq!(
            s("--backendrpcpassword=x"),
            Some(("backendrpcpassword", 21, false))
        );
        // white space around the name, in one word
        assert_eq!(s("-rpcpassword =x"), Some(("rpcpassword", 14, false)));
        assert_eq!(s("- rpcpassword = x"), Some(("rpcpassword", 15, false)));
        assert_eq!(s("--rpcpassword\t=x"), Some(("rpcpassword", 15, false)));
        // no value in the word: the next word may be it
        assert_eq!(s("-rpcpassword"), Some(("rpcpassword", 12, true)));
        assert_eq!(s("-rpcpassword="), Some(("rpcpassword", 13, true)));
        assert_eq!(s("-rpcpassword = "), Some(("rpcpassword", 14, true)));
        // not these options
        assert_eq!(s("-rpcpasswordx=1"), None);
        assert_eq!(s("-rpcuser=u"), None);
        assert_eq!(s("rpcpassword=x"), None);
        assert_eq!(s("---rpcpassword=x"), None);
    }

    fn scrubbed(args: &[&str]) -> (Vec<String>, Vec<&'static str>) {
        let mut owned: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
        let found = scrub_words(owned.iter_mut().map(|w| &mut w[..]).collect(), &N);
        let shown = owned
            .iter()
            .map(|w| String::from_utf8_lossy(w).replace('\0', "_"))
            .collect();
        (shown, found)
    }

    #[test]
    fn every_form_of_the_value_is_erased_and_nothing_else() {
        let (shown, found) = scrubbed(&[
            "yewd",
            "-rpcuser=u",
            "-rpcpassword =s1",
            "--backendrpcpassword=s2",
            "-rpcpassword",
            "s3",
            "-rpcpassword=",
            "s4",
            "-regtest",
        ]);
        assert_eq!(
            shown,
            [
                "yewd",
                "-rpcuser=u",
                "-rpcpassword =__",
                "--backendrpcpassword=__",
                "-rpcpassword",
                "__",
                "-rpcpassword=",
                "__",
                "-regtest"
            ]
        );
        assert_eq!(
            found,
            [
                "rpcpassword",
                "backendrpcpassword",
                "rpcpassword",
                "rpcpassword"
            ]
        );
        // the program's name is never a value; a bare option as the last word erases nothing
        let (shown, _) = scrubbed(&["-rpcpassword=x", "-rpcpassword"]);
        assert_eq!(shown, ["-rpcpassword=x", "-rpcpassword"]);
    }
}
