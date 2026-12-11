//! The connections over time: what each sample adds to what was known. A connection that
//! is gone stays for a while as closed, and each keeps its recent rates for a sparkline.

use crate::addr::{self, Class};
use crate::nettop::{Key, Proto, Sample};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Samples kept for the sparklines.
pub const HISTORY: usize = 90;
/// How long a connection that disappeared stays listed as closed.
pub const CLOSED_FOR: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct Conn {
    pub key: Key,
    pub iface: String,
    /// nettop's TCP state; empty for UDP.
    pub state: String,
    /// Bytes per second over the last sample.
    pub rate_in: f32,
    pub rate_out: f32,
    /// Bytes since the connection began.
    pub total_in: u64,
    pub total_out: u64,
    pub first_seen: Instant,
    /// It was already there when Relay first looked (or looked again after a pause), so it
    /// is older than `first_seen` says.
    pub older: bool,
    /// When it was found gone.
    pub closed: Option<Instant>,
    /// In plus out, bytes per second, newest last.
    pub history: VecDeque<f32>,
}

impl Conn {
    /// A socket with no other end: a TCP listener, or a UDP socket anyone can send to.
    pub fn listening(&self) -> bool {
        self.key.remote.addr.is_none()
    }

    /// Where the other end is; for a listening socket, where it listens.
    pub fn class(&self) -> Class {
        self.key
            .remote
            .addr
            .or(self.key.local.addr)
            .map_or(Class::Unspecified, addr::classify)
    }

    /// It never carried a byte.
    pub fn idle(&self) -> bool {
        self.total_in == 0 && self.total_out == 0
    }

    pub fn rate(&self) -> f32 {
        self.rate_in + self.rate_out
    }

    /// "Established", "Listening", "Bound", "Open", or "Closed" once it is gone.
    pub fn state_text(&self) -> &str {
        if self.closed.is_some() {
            "Closed"
        } else if self.state == "Listen" {
            "Listening"
        } else if !self.state.is_empty() {
            &self.state
        } else if self.key.proto == Proto::Tcp {
            ""
        } else if self.key.local.port.is_none() {
            "Unbound"
        } else if self.listening() {
            // UDP has no connections to wait for: the socket takes whatever is sent to it.
            "Bound"
        } else {
            "Open"
        }
    }
}

#[derive(Default)]
pub struct Tracker {
    pub conns: Vec<Conn>,
    /// The next sample is not the first one: what it adds is new, not merely unseen.
    primed: bool,
}

impl Tracker {
    /// Take in a sample taken at `now`.
    pub fn update(&mut self, sample: &Sample, now: Instant) {
        let mut at: HashMap<Key, usize> = self
            .conns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.key, i))
            .collect();
        let mut seen = vec![false; self.conns.len()];
        for m in &sample.flows {
            let f = &m.flow;
            let i = match at.get(&f.key) {
                Some(&i) => i,
                None => {
                    self.conns.push(Conn {
                        key: f.key,
                        iface: String::new(),
                        state: String::new(),
                        rate_in: 0.0,
                        rate_out: 0.0,
                        total_in: 0,
                        total_out: 0,
                        first_seen: now,
                        older: !self.primed,
                        closed: None,
                        history: VecDeque::new(),
                    });
                    seen.push(false);
                    at.insert(f.key, self.conns.len() - 1);
                    self.conns.len() - 1
                }
            };
            seen[i] = true;
            let c = &mut self.conns[i];
            if c.closed.take().is_some() {
                // The same ends again after it was gone: another connection.
                c.first_seen = now;
                c.older = false;
                c.history.clear();
            }
            c.iface.clone_from(&f.iface);
            c.state.clone_from(&f.state);
            (c.rate_in, c.rate_out) = (m.rate_in, m.rate_out);
            (c.total_in, c.total_out) = (f.bytes_in, f.bytes_out);
        }
        for (c, seen) in self.conns.iter_mut().zip(&seen) {
            if !seen {
                c.closed.get_or_insert(now);
                (c.rate_in, c.rate_out) = (0.0, 0.0);
            }
            if c.history.len() == HISTORY {
                c.history.pop_front();
            }
            c.history.push_back(c.rate());
        }
        self.conns.retain(|c| {
            c.closed
                .is_none_or(|at| now.duration_since(at) < CLOSED_FOR)
        });
        self.primed = true;
    }

    /// Measuring stopped for a while: what the next sample adds may have begun in between.
    pub fn interrupted(&mut self) {
        self.primed = false;
    }

    /// Bytes per second in and out over everything that is open.
    pub fn total_rate(&self) -> (f32, f32) {
        self.conns
            .iter()
            .fold((0.0, 0.0), |(i, o), c| (i + c.rate_in, o + c.rate_out))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::nettop::{Flow, Measured};

    /// A flow such as `flow(7, "tcp4 192.0.2.10:50000<->198.51.100.7:443", "Established", 10, 20)`.
    pub fn flow(pid: i32, what: &str, state: &str, bytes_in: u64, bytes_out: u64) -> Measured {
        let (proto, v6, local, remote) = crate::nettop::parse_flow(what).unwrap();
        Measured {
            flow: Flow {
                key: Key {
                    pid,
                    proto,
                    v6,
                    local,
                    remote,
                },
                iface: "en0".to_string(),
                state: state.to_string(),
                bytes_in,
                bytes_out,
            },
            rate_in: 0.0,
            rate_out: 0.0,
        }
    }

    pub fn rated(mut m: Measured, rate_in: f32, rate_out: f32) -> Measured {
        (m.rate_in, m.rate_out) = (rate_in, rate_out);
        m
    }

    pub fn sample(flows: Vec<Measured>) -> Sample {
        Sample {
            names: HashMap::new(),
            flows,
        }
    }

    const WEB: &str = "tcp4 192.0.2.10:50000<->198.51.100.7:443";
    const DNS: &str = "udp4 192.168.1.20:50001<->192.168.1.1:53";

    #[test]
    fn a_connection_that_disappears_stays_closed_for_thirty_seconds() {
        let t0 = Instant::now();
        let mut t = Tracker::default();
        t.update(
            &sample(vec![
                rated(flow(7, WEB, "Established", 100, 50), 10.0, 5.0),
                flow(7, DNS, "", 1, 1),
            ]),
            t0,
        );
        assert_eq!(t.conns.len(), 2);
        assert!(t.conns.iter().all(|c| c.closed.is_none() && c.older));
        assert_eq!(t.total_rate(), (10.0, 5.0));

        let t1 = t0 + Duration::from_secs(2);
        t.update(&sample(vec![flow(7, DNS, "", 1, 1)]), t1);
        let web = &t.conns[0];
        assert_eq!(web.closed, Some(t1));
        assert_eq!(web.state_text(), "Closed");
        // What it had moved is still there to read; it moves nothing now.
        assert_eq!((web.total_in, web.total_out, web.rate()), (100, 50, 0.0));
        assert_eq!(t.total_rate(), (0.0, 0.0));

        t.update(
            &sample(vec![flow(7, DNS, "", 1, 1)]),
            t1 + Duration::from_secs(29),
        );
        assert_eq!(t.conns.len(), 2);
        t.update(&sample(vec![flow(7, DNS, "", 1, 1)]), t1 + CLOSED_FOR);
        assert_eq!(t.conns.len(), 1);
        assert_eq!(t.conns[0].key.remote.port, Some(53));
    }

    #[test]
    fn only_what_the_first_sample_held_is_older_than_it_looks() {
        let t0 = Instant::now();
        let mut t = Tracker::default();
        t.update(&sample(vec![flow(7, WEB, "Established", 0, 0)]), t0);
        let t1 = t0 + Duration::from_secs(2);
        t.update(
            &sample(vec![
                flow(7, WEB, "Established", 0, 0),
                flow(7, DNS, "", 0, 0),
            ]),
            t1,
        );
        assert!(t.conns[0].older && !t.conns[1].older);
        assert_eq!((t.conns[0].first_seen, t.conns[1].first_seen), (t0, t1));
        // After a pause nobody knows when a new one began.
        t.interrupted();
        let other = "tcp4 192.0.2.10:50002<->198.51.100.8:443";
        t.update(&sample(vec![flow(7, other, "Established", 0, 0)]), t1);
        assert!(
            t.conns
                .iter()
                .find(|c| c.key.local.port == Some(50002))
                .unwrap()
                .older
        );
    }

    #[test]
    fn the_same_ends_again_are_a_new_connection() {
        let t0 = Instant::now();
        let mut t = Tracker::default();
        t.update(&sample(vec![flow(7, WEB, "Established", 9, 9)]), t0);
        t.update(&sample(vec![]), t0 + Duration::from_secs(2));
        let t2 = t0 + Duration::from_secs(4);
        t.update(&sample(vec![flow(7, WEB, "Established", 1, 0)]), t2);
        let c = &t.conns[0];
        assert_eq!((c.closed, c.first_seen, c.older), (None, t2, false));
        assert_eq!((c.total_in, c.history.len()), (1, 1));
    }

    #[test]
    fn each_keeps_its_recent_rates() {
        let t0 = Instant::now();
        let mut t = Tracker::default();
        for i in 0..(HISTORY + 10) {
            let m = rated(flow(7, WEB, "Established", 0, 0), i as f32, 1.0);
            t.update(&sample(vec![m]), t0 + Duration::from_secs(i as u64));
        }
        let h = &t.conns[0].history;
        assert_eq!(h.len(), HISTORY);
        assert_eq!(*h.back().unwrap(), (HISTORY + 9) as f32 + 1.0);
        assert_eq!(*h.front().unwrap(), 11.0);
    }

    #[test]
    fn what_a_connection_is() {
        let mut t = Tracker::default();
        t.update(
            &sample(vec![
                flow(7, WEB, "Established", 5, 0),
                flow(7, "tcp4 127.0.0.1:3000<->*:*", "Listen", 0, 0),
                flow(7, "udp4 *:5353<->*:*", "", 3, 3),
                flow(7, "udp6 *.*<->*.*", "", 0, 0),
                flow(7, DNS, "", 0, 0),
                flow(7, "tcp6 *.8080<->*.*", "Listen", 0, 0),
                flow(
                    7,
                    "tcp4 127.0.0.1:50005<->127.0.0.1:3000",
                    "Established",
                    1,
                    1,
                ),
            ]),
            Instant::now(),
        );
        let c = &t.conns;
        let states: Vec<&str> = c.iter().map(Conn::state_text).collect();
        assert_eq!(
            states,
            [
                "Established",
                "Listening",
                "Bound",
                "Unbound",
                "Open",
                "Listening",
                "Established"
            ]
        );
        let listening: Vec<bool> = c.iter().map(Conn::listening).collect();
        assert_eq!(listening, [false, true, true, true, false, true, false]);
        let classes: Vec<Class> = c.iter().map(Conn::class).collect();
        assert_eq!(
            classes,
            [
                Class::Public,
                Class::Loopback,
                Class::Unspecified,
                Class::Unspecified,
                Class::Private,
                Class::Unspecified,
                Class::Loopback
            ]
        );
        assert!(!c[0].idle() && c[1].idle() && !c[2].idle() && c[4].idle());
    }
}
