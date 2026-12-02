//! Process hardening. This is the only module in the workspace that uses `unsafe`
//! (three libc calls, each with no memory-safety implications for Rust code).
#![allow(unsafe_code)]

/// Disable core dumps / ptrace-attach and try to lock memory so secrets are
/// never written to swap. Failures are reported, not fatal, except where the
/// caller asks for strictness.
pub fn harden(require_mlock: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            eprintln!("rbao: warning: could not clear PR_SET_DUMPABLE");
        }
    }
    #[cfg(unix)]
    unsafe {
        let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &lim) != 0 {
            eprintln!("rbao: warning: could not disable core dumps");
        }
        if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0 {
            let msg = "could not mlockall (grant CAP_IPC_LOCK or raise RLIMIT_MEMLOCK); secrets may be swapped to disk";
            if require_mlock {
                return Err(msg.into());
            }
            eprintln!("rbao: warning: {msg}");
        }
    }
    Ok(())
}
