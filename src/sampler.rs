//! The background thread that runs nettop again and again and looks up whose each pid is,
//! so that the window never waits on a subprocess or the kernel.

use crate::identity;
use crate::nettop::{self, Sample};
use crate::sys;
use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What is known about a process besides its pid.
#[derive(Clone, Debug, PartialEq)]
pub struct ProcInfo {
    /// The full name: nettop's is cut to 15 characters.
    pub name: String,
    /// Empty when the process was gone before it could be asked.
    pub path: String,
    /// Runs from one of the system's own folders.
    pub apple: bool,
}

pub enum Msg {
    Sample(Sample, HashMap<i32, ProcInfo>),
    /// nettop could not be run or printed something else.
    Failed,
}

struct Shared {
    paused: bool,
    secs: u64,
}

#[derive(Clone)]
pub struct Ctl(Arc<Mutex<Shared>>);

impl Ctl {
    fn new() -> Ctl {
        Ctl(Arc::new(Mutex::new(Shared {
            paused: false,
            secs: 2,
        })))
    }

    /// For an app that measures nothing: tests.
    #[cfg(test)]
    pub fn idle() -> Ctl {
        Ctl::new()
    }

    /// Stop or resume measuring.
    pub fn pause(&self, paused: bool) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).paused = paused;
    }

    #[cfg(test)]
    pub fn paused(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).paused
    }

    /// Seconds each run measures over, which is also how often the list is renewed.
    pub fn interval(&self, secs: u64) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).secs = secs.max(1);
    }

    fn state(&self) -> (bool, u64) {
        let shared = self.0.lock().unwrap_or_else(|e| e.into_inner());
        (shared.paused, shared.secs)
    }
}

/// `wake` is called after each message, to have the window repaint. The thread ends when
/// the receiver is dropped.
pub fn spawn(wake: impl Fn() + Send + 'static) -> (Ctl, Receiver<Msg>) {
    let ctl = Ctl::new();
    let (tx, rx) = mpsc::channel();
    let shared = ctl.clone();
    std::thread::spawn(move || {
        // Per pid, with nettop's name for it: a pid given to another program is asked again.
        let mut known: HashMap<i32, (String, ProcInfo)> = HashMap::new();
        loop {
            let (paused, secs) = shared.state();
            if paused {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let sample = nettop::measure(secs);
            // A run that was under way when the pause began is not shown: the list is frozen.
            if shared.state().0 {
                continue;
            }
            let failed = sample.is_none();
            let msg = match sample {
                Some(sample) => {
                    known.retain(|pid, _| sample.names.contains_key(pid));
                    for (&pid, short) in &sample.names {
                        if known.get(&pid).is_none_or(|(was, _)| was != short) {
                            known.insert(pid, (short.clone(), identify(pid, short)));
                        }
                    }
                    let procs = known
                        .iter()
                        .map(|(&pid, (_, p))| (pid, p.clone()))
                        .collect();
                    Msg::Sample(sample, procs)
                }
                None => Msg::Failed,
            };
            if tx.send(msg).is_err() {
                return;
            }
            wake();
            if failed {
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    });
    (ctl, rx)
}

/// The full name and the executable of a pid, falling back on nettop's short name.
pub fn identify(pid: i32, short: &str) -> ProcInfo {
    let path = sys::path(pid).unwrap_or_default();
    let name = path
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .or_else(|| sys::name(pid))
        .unwrap_or_else(|| short.to_string());
    ProcInfo {
        apple: identity::apple_path(&path),
        name,
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_is_given_its_full_name_and_path() {
        let me = identify(std::process::id() as i32, "relay-012345678");
        assert!(me.path.contains("relay") && me.path.ends_with(&me.name));
        assert!(!me.apple);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_pid_is_given_its_full_name_and_path() {
        let launchd = identify(1, "launchd");
        assert_eq!(launchd.name, "launchd");
        assert_eq!(launchd.path, "/sbin/launchd");
        assert!(launchd.apple);
        let me = identify(std::process::id() as i32, "relay-0123456789");
        assert!(me.path.contains("relay") && me.path.ends_with(&me.name));
        assert!(!me.apple);
    }

    #[test]
    fn a_process_that_is_gone_keeps_the_name_nettop_had() {
        let gone = identify(-5, "Some Helper (Re");
        assert_eq!(gone.name, "Some Helper (Re");
        assert_eq!(gone.path, "");
        assert!(!gone.apple);
    }
}
