//! Linux: the executable and the name of a process, from /proc.

/// The executable of a process; None when it has exited or is another user's.
pub fn path(pid: i32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| {
            p.to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string()
        })
}

/// The kernel's name for a process, up to 15 bytes.
pub fn name(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_a_name_and_a_path() {
        let me = std::process::id() as i32;
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            std::fs::canonicalize(path(me).unwrap()).unwrap(),
            std::fs::canonicalize(exe).unwrap()
        );
        assert!(!name(me).unwrap().is_empty());
        assert_eq!(path(-5), None);
    }
}
