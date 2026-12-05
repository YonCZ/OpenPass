pub mod audit;
pub mod crypto;
pub mod error;
pub mod format;
pub mod merge;
pub mod model;
pub mod policy;

#[cfg(target_os = "macos")]
pub fn disable_core_dumps() -> std::io::Result<()> {
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub fn disable_core_dumps() -> std::io::Result<()> {
    Ok(())
}
