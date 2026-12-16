pub mod auth;
pub mod broker;
pub mod daemon;
pub mod error;
pub mod http;
pub mod mcp;
pub mod presets;
pub mod proxy;
pub mod reveal;
pub mod runner;
pub mod scrub;
pub mod secret_file;
pub mod ssh;
pub mod vault;

/// Best-effort disable OS core dumps so decrypted secrets are not written to crash files.
#[cfg(unix)]
pub fn disable_core_dumps() {
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

#[cfg(not(unix))]
pub fn disable_core_dumps() {}
