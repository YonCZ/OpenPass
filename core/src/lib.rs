mod cbor;

pub mod agent;
pub mod audit;
pub mod crypto;
pub mod device;
pub mod error;
pub mod ffi;
pub mod format;
pub mod login_url;
pub mod merge;
pub mod model;
pub mod pairing;
pub mod policy;
pub mod records;
pub mod recovery;
pub mod storage;
pub mod sync;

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

#[cfg(all(target_os = "macos", test))]
fn core_dump_limit() -> std::io::Result<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) == 0 {
            Ok((limit.rlim_cur, limit.rlim_max))
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    #[test]
    fn disables_core_dumps() {
        super::disable_core_dumps().unwrap();
        assert_eq!(super::core_dump_limit().unwrap(), (0, 0));
    }
}
