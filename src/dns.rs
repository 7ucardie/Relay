//! Host names for addresses: reverse DNS through `getnameinfo`, on a few worker threads. A
//! lookup asks the Mac's configured DNS server about the address, so it only happens while
//! the user has names switched on, and once per address.

use std::collections::HashMap;
use std::ffi::CStr;
use std::net::IpAddr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

/// Lookups in flight at most: a table full of new addresses must not flood the DNS server.
const WORKERS: usize = 4;

/// The name the system's resolver has for an address. Blocks, for as long as the DNS server
/// takes: never call it from the window.
pub fn lookup(addr: IpAddr) -> Option<String> {
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: each sockaddr is zeroed, which is valid for it, then filled in, and is passed
    // with its own size; the host buffer is passed with its length.
    let status = unsafe {
        match addr {
            IpAddr::V4(a) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                #[cfg(target_os = "macos")]
                {
                    sa.sin_len = size_of::<libc::sockaddr_in>() as u8;
                }
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
                libc::getnameinfo(
                    &sa as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(a) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                #[cfg(target_os = "macos")]
                {
                    sa.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
                }
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = a.octets();
                libc::getnameinfo(
                    &sa as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if status != 0 {
        return None;
    }
    // SAFETY: getnameinfo succeeded, so the buffer holds a terminated string.
    let name = unsafe { CStr::from_ptr(host.as_ptr()) }.to_string_lossy();
    clean(&name, addr)
}

/// A name worth showing: not empty, not the address again, no trailing root dot.
fn clean(name: &str, addr: IpAddr) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    (!name.is_empty() && name.parse::<IpAddr>().ok() != Some(addr) && !name.contains(' '))
        .then(|| name.to_string())
}

/// Every answer, kept for the life of the app: Some(name), or None for an address that has
/// no name, so that it is not asked about again.
pub type Names = HashMap<IpAddr, Option<String>>;

pub struct Resolver {
    names: Names,
    /// Asked, not answered yet.
    asked: std::collections::HashSet<IpAddr>,
    jobs: Sender<IpAddr>,
    done: Receiver<(IpAddr, Option<String>)>,
}

impl Resolver {
    /// `wake` is called after each answer. The workers end when the resolver is dropped.
    pub fn start(wake: impl Fn() + Send + Sync + 'static) -> Resolver {
        Resolver::with_workers(WORKERS, wake)
    }

    /// One that never answers, for tests: nothing leaves the machine.
    #[cfg(test)]
    pub fn idle() -> Resolver {
        Resolver::with_workers(0, || {})
    }

    fn with_workers(workers: usize, wake: impl Fn() + Send + Sync + 'static) -> Resolver {
        let (jobs, todo) = mpsc::channel::<IpAddr>();
        let (answers, done) = mpsc::channel();
        let todo = Arc::new(Mutex::new(todo));
        let wake = Arc::new(wake);
        for _ in 0..workers {
            let (todo, answers, wake) = (todo.clone(), answers.clone(), wake.clone());
            std::thread::spawn(move || {
                loop {
                    // The lock is held while waiting for work, not while looking up.
                    let next = todo.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(addr) = next else { return };
                    if answers.send((addr, lookup(addr))).is_err() {
                        return;
                    }
                    wake();
                }
            });
        }
        Resolver {
            names: Names::new(),
            asked: Default::default(),
            jobs,
            done,
        }
    }

    /// Queue a lookup unless the address was asked about before.
    pub fn request(&mut self, addr: IpAddr) {
        if !self.names.contains_key(&addr) && self.asked.insert(addr) {
            let _ = self.jobs.send(addr);
        }
    }

    /// Take in the answers that arrived; true when there were any.
    pub fn poll(&mut self) -> bool {
        let mut any = false;
        while let Ok((addr, name)) = self.done.try_recv() {
            self.asked.remove(&addr);
            self.names.insert(addr, name);
            any = true;
        }
        any
    }

    pub fn names(&self) -> &Names {
        &self.names
    }

    /// Lookups queued or under way.
    pub fn waiting(&self) -> usize {
        self.asked.len()
    }

    #[cfg(test)]
    pub fn learn(&mut self, addr: IpAddr, name: Option<&str>) {
        self.names.insert(addr, name.map(str::to_string));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn names_are_tidied() {
        let addr: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            clean("host.example.net.", addr).as_deref(),
            Some("host.example.net")
        );
        assert_eq!(
            clean("host.example.net", addr).as_deref(),
            Some("host.example.net")
        );
        assert_eq!(clean("198.51.100.7", addr), None);
        assert_eq!(clean("", addr), None);
        assert_eq!(clean(" . ", addr), None);
    }

    /// Loopback is answered from /etc/hosts on any Mac: nothing leaves the machine. Linux
    /// distributions name ::1 differently (ip6-localhost), or not at all.
    #[test]
    fn the_system_resolver_names_loopback() {
        assert_eq!(
            lookup("127.0.0.1".parse().unwrap()).as_deref(),
            Some("localhost")
        );
        #[cfg(target_os = "macos")]
        assert_eq!(lookup("::1".parse().unwrap()).as_deref(), Some("localhost"));
    }

    #[test]
    fn workers_answer_once_and_the_answer_is_kept() {
        let mut resolver = Resolver::start(|| {});
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        resolver.request(addr);
        resolver.request(addr);
        assert_eq!(resolver.waiting(), 1);
        let began = Instant::now();
        while !resolver.poll() {
            assert!(began.elapsed() < Duration::from_secs(20), "no answer");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(resolver.waiting(), 0);
        assert_eq!(resolver.names()[&addr].as_deref(), Some("localhost"));
        // Known now: not asked again.
        resolver.request(addr);
        assert_eq!(resolver.waiting(), 0);
    }

    #[test]
    fn an_idle_resolver_never_answers() {
        let mut resolver = Resolver::idle();
        resolver.request("198.51.100.7".parse().unwrap());
        assert!(!resolver.poll());
        assert!(resolver.names().is_empty());
    }
}
