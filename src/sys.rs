//! libproc: the full name and executable path of a process. nettop cuts names short.

use std::ffi::c_void;

const PATH_MAX: usize = 4096;

fn bytes_text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// The executable of a process; None when it has exited.
pub fn path(pid: i32) -> Option<String> {
    let mut buf = [0u8; PATH_MAX];
    // SAFETY: the buffer is as long as the size passed with it.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut c_void, PATH_MAX as u32) };
    (n > 0).then(|| bytes_text(&buf[..n as usize]))
}

/// The name the kernel has for a process, up to 32 bytes of it. Only for the user's own
/// processes: it is what is left to go by when there is no path.
pub fn name(pid: i32) -> Option<String> {
    let mut buf = [0u8; 64];
    // SAFETY: the buffer is as long as the size passed with it.
    let n = unsafe { libc::proc_name(pid, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    (n > 0).then(|| bytes_text(&buf[..n as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_and_launchd_have_a_name_and_a_path() {
        let me = std::process::id() as i32;
        let exe = std::env::current_exe().unwrap();
        let path = path(me).unwrap();
        assert_eq!(
            std::fs::canonicalize(&path).unwrap(),
            std::fs::canonicalize(&exe).unwrap()
        );
        assert!(!name(me).unwrap().is_empty());
        // Another user's process gives its path but, without root, not its name.
        assert_eq!(super::path(1).as_deref(), Some("/sbin/launchd"));
    }

    #[test]
    fn a_pid_that_does_not_exist_has_neither() {
        assert_eq!(path(-5), None);
        assert_eq!(name(-5), None);
    }
}
