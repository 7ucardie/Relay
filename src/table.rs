//! What the table shows: which connections pass the filters and the search, in what order,
//! grouped by process or by remote host, and a connection put into a sentence.

use crate::addr::{self, Class};
use crate::dns::Names;
use crate::history::Conn;
use crate::nettop::Proto;
use crate::sampler::ProcInfo;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Sockets with another end.
    Connections,
    /// Sockets waiting for someone to connect or send.
    Listening,
    /// The connections added up per remote host.
    Hosts,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Col {
    Process,
    Proto,
    Local,
    Remote,
    State,
    Iface,
    In,
    Out,
    TotalIn,
    TotalOut,
    Age,
    // By remote host.
    Host,
    Address,
    Class,
    Procs,
    Conns,
}

impl Col {
    pub fn label(self) -> &'static str {
        match self {
            Col::Process => "Process",
            Col::Proto => "Protocol",
            Col::Local => "Local",
            Col::Remote => "Remote",
            Col::State => "State",
            Col::Iface => "Interface",
            Col::In => "In /s",
            Col::Out => "Out /s",
            Col::TotalIn => "Total in",
            Col::TotalOut => "Total out",
            Col::Age => "Age",
            Col::Host => "Remote host",
            Col::Address => "Address",
            Col::Class => "Network",
            Col::Procs => "Processes",
            Col::Conns => "Connections",
        }
    }

    pub fn tip(self) -> &'static str {
        match self {
            Col::In | Col::Out => "Bytes per second over the last interval, measured by nettop",
            Col::TotalIn | Col::TotalOut => "Bytes since the connection began",
            Col::Age => {
                "How long Relay has seen it. A + marks one that was already open when Relay started watching: it is older"
            }
            Col::State => {
                "TCP: the state of the connection. UDP has none: Bound takes whatever is sent to its port, Open has one other end"
            }
            Col::Class => "Where the address is: this Mac, a private network, or the internet",
            _ => "",
        }
    }

    /// Numbers start with the biggest, text with A.
    pub fn numeric(self) -> bool {
        matches!(
            self,
            Col::In | Col::Out | Col::TotalIn | Col::TotalOut | Col::Age | Col::Procs | Col::Conns
        )
    }
}

pub fn columns(mode: Mode) -> &'static [Col] {
    match mode {
        Mode::Connections => &[
            Col::Process,
            Col::Proto,
            Col::Local,
            Col::Remote,
            Col::State,
            Col::Iface,
            Col::In,
            Col::Out,
            Col::TotalIn,
            Col::TotalOut,
            Col::Age,
        ],
        // No remote end to show.
        Mode::Listening => &[
            Col::Process,
            Col::Proto,
            Col::Local,
            Col::State,
            Col::Iface,
            Col::In,
            Col::Out,
            Col::TotalIn,
            Col::TotalOut,
            Col::Age,
        ],
        Mode::Hosts => &[
            Col::Host,
            Col::Address,
            Col::Class,
            Col::Procs,
            Col::Conns,
            Col::In,
            Col::Out,
            Col::TotalIn,
            Col::TotalOut,
        ],
    }
}

/// `col` None is the order to start with: by total rate, then by total bytes.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Sort {
    pub col: Option<Col>,
    pub desc: bool,
}

impl Sort {
    pub const RATE: Sort = Sort {
        col: None,
        desc: true,
    };
}

/// What is shown: true lists it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Filters {
    /// Connections of this Mac with itself.
    pub loopback: bool,
    /// Connections within private networks, and multicast.
    pub lan: bool,
    /// Connections that never carried a byte.
    pub idle: bool,
    /// Processes that are part of macOS.
    pub apple: bool,
    /// Connections that ended in the last 30 seconds.
    pub closed: bool,
}

impl Filters {
    pub const ALL: Filters = Filters {
        loopback: true,
        lan: true,
        idle: true,
        apple: true,
        closed: true,
    };
}

impl Default for Filters {
    fn default() -> Self {
        Filters {
            loopback: false,
            lan: true,
            idle: false,
            apple: true,
            closed: true,
        }
    }
}

/// What decides which rows are shown and in what order.
pub struct View<'a> {
    pub mode: Mode,
    pub filters: Filters,
    /// Lower-case search words; all must match.
    pub tokens: &'a [String],
    /// Only this process.
    pub pid: Option<i32>,
    pub grouped: bool,
    pub sort: Sort,
    /// Processes the user folded.
    pub folded: &'a HashSet<i32>,
    /// None while names are switched off.
    pub names: Option<&'a Names>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sums {
    pub rate_in: f32,
    pub rate_out: f32,
    pub total_in: u64,
    pub total_out: u64,
}

impl Sums {
    fn add(&mut self, c: &Conn) {
        self.rate_in += c.rate_in;
        self.rate_out += c.rate_out;
        self.total_in += c.total_in;
        self.total_out += c.total_out;
    }

    fn rate(&self) -> f32 {
        self.rate_in + self.rate_out
    }

    fn total(&self) -> u64 {
        self.total_in + self.total_out
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Row {
    /// A process with the sum of its listed connections.
    Proc {
        pid: i32,
        conns: usize,
        open: bool,
        sums: Sums,
        /// When the oldest of them was first seen.
        oldest: Instant,
    },
    /// Index into the tracker's connections.
    Conn { idx: usize, nested: bool },
}

#[derive(Clone, Debug, PartialEq)]
pub struct HostRow {
    /// The name, or the address when it has none.
    pub host: String,
    pub named: bool,
    /// A name can stand for several addresses.
    pub addrs: Vec<IpAddr>,
    pub class: Class,
    pub pids: Vec<i32>,
    /// Indexes into the tracker's connections.
    pub conns: Vec<usize>,
    pub sums: Sums,
}

/// The name to show for an address: "localhost" for loopback, else what reverse DNS said.
pub fn host_name(addr: IpAddr, names: Option<&Names>) -> Option<&str> {
    if addr::classify(addr) == Class::Loopback {
        return Some("localhost");
    }
    names?.get(&addr)?.as_deref()
}

pub fn proc_name(procs: &HashMap<i32, ProcInfo>, pid: i32) -> &str {
    procs.get(&pid).map_or("?", |p| p.name.as_str())
}

/// "TCP 4", "UDP 6".
pub fn proto_text(c: &Conn) -> String {
    format!("{} {}", c.key.proto.label(), if c.key.v6 { 6 } else { 4 })
}

/// "443 (https)"
pub fn port_text(port: u16) -> String {
    match addr::port_name(port) {
        Some(name) => format!("{port} ({name})"),
        None => port.to_string(),
    }
}

/// "12 s", "3 min", "2 h"; with a + when it is older than Relay knows.
pub fn age_text(age: Duration, older: bool) -> String {
    let s = age.as_secs();
    let text = match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        3600..86400 => format!("{} h", s / 3600),
        _ => format!("{} d", s / 86400),
    };
    if older { format!("{text}+") } else { text }
}

/// Everything the search looks through, lower case.
fn haystack(c: &Conn, procs: &HashMap<i32, ProcInfo>, names: Option<&Names>) -> String {
    let mut hay = format!(
        "{} {} {} {} {} {} {} {}",
        proc_name(procs, c.key.pid),
        c.key.pid,
        proto_text(c),
        if c.key.v6 { "ipv6" } else { "ipv4" },
        c.key.local.text(),
        c.state_text(),
        c.iface,
        c.class().label(),
    );
    if !c.listening() {
        hay.push(' ');
        hay.push_str(&c.key.remote.text());
    }
    if let Some(host) = c.key.remote.addr.and_then(|a| host_name(a, names)) {
        hay.push(' ');
        hay.push_str(host);
    }
    for port in [c.key.local.port, c.key.remote.port].into_iter().flatten() {
        if let Some(name) = addr::port_name(port) {
            hay.push(' ');
            hay.push_str(name);
        }
    }
    hay.to_lowercase()
}

/// Whether a connection is listed in this view.
pub fn shown(c: &Conn, procs: &HashMap<i32, ProcInfo>, view: &View) -> bool {
    let f = view.filters;
    if c.listening() != (view.mode == Mode::Listening) {
        return false;
    }
    if view.pid.is_some_and(|pid| pid != c.key.pid) {
        return false;
    }
    if !f.closed && c.closed.is_some() {
        return false;
    }
    if !f.apple && procs.get(&c.key.pid).is_some_and(|p| p.apple) {
        return false;
    }
    // Where the other end is, and whether anything was exchanged with it, says nothing
    // about a socket that has no other end.
    if view.mode != Mode::Listening {
        let hidden = match c.class() {
            Class::Loopback => !f.loopback,
            Class::Private | Class::Multicast => !f.lan,
            Class::Public | Class::Unspecified => false,
        };
        if hidden || (!f.idle && c.idle()) {
            return false;
        }
    }
    if view.tokens.is_empty() {
        return true;
    }
    let hay = haystack(c, procs, view.names);
    view.tokens.iter().all(|t| hay.contains(t.as_str()))
}

fn by_rate(a: (f32, u64), b: (f32, u64)) -> Ordering {
    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
}

fn compare(
    conns: &[Conn],
    procs: &HashMap<i32, ProcInfo>,
    names: Option<&Names>,
    a: usize,
    b: usize,
    sort: Sort,
) -> Ordering {
    let (ca, cb) = (&conns[a], &conns[b]);
    let remote = |c: &Conn| {
        let host = c.key.remote.addr.and_then(|a| host_name(a, names));
        (
            host.map(str::to_lowercase),
            c.key.remote.addr,
            c.key.remote.port,
        )
    };
    let ord = match sort.col {
        Some(Col::Process) => proc_name(procs, ca.key.pid)
            .to_lowercase()
            .cmp(&proc_name(procs, cb.key.pid).to_lowercase())
            .then(ca.key.pid.cmp(&cb.key.pid)),
        Some(Col::Proto) => (ca.key.proto, ca.key.v6).cmp(&(cb.key.proto, cb.key.v6)),
        Some(Col::Local) => ca.key.local.cmp(&cb.key.local),
        Some(Col::Remote) => {
            // Names before bare addresses.
            let (ra, rb) = (remote(ca), remote(cb));
            (ra.0.is_none(), ra).cmp(&(rb.0.is_none(), rb))
        }
        Some(Col::State) => ca.state_text().cmp(cb.state_text()),
        Some(Col::Iface) => ca.iface.cmp(&cb.iface),
        Some(Col::In) => ca.rate_in.total_cmp(&cb.rate_in),
        Some(Col::Out) => ca.rate_out.total_cmp(&cb.rate_out),
        Some(Col::TotalIn) => ca.total_in.cmp(&cb.total_in),
        Some(Col::TotalOut) => ca.total_out.cmp(&cb.total_out),
        // The longest seen is the one first seen earliest.
        Some(Col::Age) => cb.first_seen.cmp(&ca.first_seen),
        _ => by_rate(
            (ca.rate(), ca.total_in + ca.total_out),
            (cb.rate(), cb.total_in + cb.total_out),
        ),
    };
    let ord = if sort.desc { ord.reverse() } else { ord };
    ord.then_with(|| ca.key.cmp(&cb.key))
}

/// The rows of the Connections and Listening views: a flat sorted list, or with `grouped`
/// and no search a process row above its connections, carrying their sum.
pub fn build_rows(conns: &[Conn], procs: &HashMap<i32, ProcInfo>, view: &View) -> Vec<Row> {
    let mut listed: Vec<usize> = (0..conns.len())
        .filter(|&i| shown(&conns[i], procs, view))
        .collect();
    listed.sort_by(|&a, &b| compare(conns, procs, view.names, a, b, view.sort));
    if !view.grouped || !view.tokens.is_empty() {
        return listed
            .into_iter()
            .map(|idx| Row::Conn { idx, nested: false })
            .collect();
    }

    struct Group {
        pid: i32,
        sums: Sums,
        oldest: Instant,
        conns: Vec<usize>,
    }
    let mut at: HashMap<i32, usize> = HashMap::new();
    let mut groups: Vec<Group> = Vec::new();
    for idx in listed {
        let c = &conns[idx];
        let g = *at.entry(c.key.pid).or_insert_with(|| {
            groups.push(Group {
                pid: c.key.pid,
                sums: Sums::default(),
                oldest: c.first_seen,
                conns: Vec::new(),
            });
            groups.len() - 1
        });
        let group = &mut groups[g];
        // Closed connections stay listed but move nothing: only their totals count.
        group.sums.add(c);
        group.oldest = group.oldest.min(c.first_seen);
        group.conns.push(idx);
    }
    let name = |g: &Group| proc_name(procs, g.pid).to_lowercase();
    groups.sort_by(|a, b| {
        let by_name = || name(a).cmp(&name(b));
        let ord = match view.sort.col {
            Some(Col::In) => a.sums.rate_in.total_cmp(&b.sums.rate_in),
            Some(Col::Out) => a.sums.rate_out.total_cmp(&b.sums.rate_out),
            Some(Col::TotalIn) => a.sums.total_in.cmp(&b.sums.total_in),
            Some(Col::TotalOut) => a.sums.total_out.cmp(&b.sums.total_out),
            Some(Col::Age) => b.oldest.cmp(&a.oldest),
            None => by_rate(
                (a.sums.rate(), a.sums.total()),
                (b.sums.rate(), b.sums.total()),
            ),
            Some(Col::Process) => by_name(),
            // A column of the connections: the processes stay in name order, and their
            // connections are ordered by it.
            Some(_) => return by_name().then(a.pid.cmp(&b.pid)),
        };
        let ord = if view.sort.desc { ord.reverse() } else { ord };
        ord.then_with(by_name).then(a.pid.cmp(&b.pid))
    });
    let mut rows = Vec::new();
    for g in groups {
        let open = !view.folded.contains(&g.pid);
        rows.push(Row::Proc {
            pid: g.pid,
            conns: g.conns.len(),
            open,
            sums: g.sums,
            oldest: g.oldest,
        });
        if open {
            rows.extend(
                g.conns
                    .into_iter()
                    .map(|idx| Row::Conn { idx, nested: true }),
            );
        }
    }
    rows
}

/// The By remote host view: every listed connection added to the host at its other end.
/// Addresses that share a name are one host.
pub fn build_hosts(conns: &[Conn], procs: &HashMap<i32, ProcInfo>, view: &View) -> Vec<HostRow> {
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut hosts: Vec<HostRow> = Vec::new();
    for (idx, c) in conns.iter().enumerate() {
        let Some(addr) = c.key.remote.addr else {
            continue;
        };
        if !shown(c, procs, view) {
            continue;
        }
        let name = host_name(addr, view.names);
        let host = name.map_or_else(|| addr.to_string(), str::to_string);
        let h = *at.entry(host.clone()).or_insert_with(|| {
            hosts.push(HostRow {
                host,
                named: name.is_some(),
                addrs: Vec::new(),
                class: addr::classify(addr),
                pids: Vec::new(),
                conns: Vec::new(),
                sums: Sums::default(),
            });
            hosts.len() - 1
        });
        let row = &mut hosts[h];
        if !row.addrs.contains(&addr) {
            row.addrs.push(addr);
        }
        if !row.pids.contains(&c.key.pid) {
            row.pids.push(c.key.pid);
        }
        row.conns.push(idx);
        row.sums.add(c);
    }
    for h in &mut hosts {
        h.addrs.sort();
    }
    hosts.sort_by(|a, b| {
        let ord = match view.sort.col {
            Some(Col::Host) => {
                (!a.named, a.host.to_lowercase()).cmp(&(!b.named, b.host.to_lowercase()))
            }
            Some(Col::Address) => a.addrs.cmp(&b.addrs),
            Some(Col::Class) => a.class.cmp(&b.class),
            Some(Col::Procs) => a.pids.len().cmp(&b.pids.len()),
            Some(Col::Conns) => a.conns.len().cmp(&b.conns.len()),
            Some(Col::In) => a.sums.rate_in.total_cmp(&b.sums.rate_in),
            Some(Col::Out) => a.sums.rate_out.total_cmp(&b.sums.rate_out),
            Some(Col::TotalIn) => a.sums.total_in.cmp(&b.sums.total_in),
            Some(Col::TotalOut) => a.sums.total_out.cmp(&b.sums.total_out),
            _ => by_rate(
                (a.sums.rate(), a.sums.total()),
                (b.sums.rate(), b.sums.total()),
            ),
        };
        let ord = if view.sort.desc { ord.reverse() } else { ord };
        ord.then_with(|| a.host.cmp(&b.host))
    });
    hosts
}

/// What a connection is, in a sentence: "Google Chrome has an established TCP connection
/// to example.com (198.51.100.7) on port 443 (https) over en0."
pub fn sentence(c: &Conn, name: &str, host: Option<&str>) -> String {
    let closed = c.closed.is_some();
    let over = if c.iface.is_empty() {
        String::new()
    } else {
        format!(" over {}", c.iface)
    };
    let text = if let Some(addr) = c.key.remote.addr {
        let target = match host {
            Some(host) => format!("{host} ({addr})"),
            None => addr.to_string(),
        };
        // Somebody else's connection to a service here: a named port on this side only.
        let named = |p: Option<u16>| p.filter(|&p| addr::port_name(p).is_some());
        let incoming = named(c.key.local.port)
            .filter(|_| c.key.proto == Proto::Tcp && named(c.key.remote.port).is_none());
        let port = match incoming {
            Some(p) => format!(" to port {} of this Mac", port_text(p)),
            None => c
                .key
                .remote
                .port
                .map_or(String::new(), |p| format!(" on port {}", port_text(p))),
        };
        let what = match (c.key.proto, c.state.as_str()) {
            (Proto::Udp, _) if closed => "exchanged UDP datagrams with".to_string(),
            (Proto::Udp, _) => "exchanges UDP datagrams with".to_string(),
            (Proto::Quic, _) => format!("{} a QUIC connection to", has(closed)),
            (Proto::Tcp, "Established") if closed => "had a TCP connection to".to_string(),
            (Proto::Tcp, "Established") => "has an established TCP connection to".to_string(),
            (Proto::Tcp, "") => format!("{} a TCP connection to", has(closed)),
            (Proto::Tcp, state) => {
                format!("{} a TCP connection in state {state} to", has(closed))
            }
        };
        let what = match incoming {
            Some(_) => what.replace(" to", " from"),
            None => what,
        };
        format!("{name} {what} {target}{port}{over}")
    } else {
        let place = match c.key.local.addr {
            None => " on every address of this Mac".to_string(),
            Some(a) if addr::classify(a) == Class::Loopback => {
                format!(" on {a}, which only this Mac can reach")
            }
            Some(a) => format!(" on {a}{over}"),
        };
        match (c.key.proto, c.key.local.port) {
            (Proto::Tcp, Some(p)) if c.state == "Listen" => format!(
                "{name} {} for TCP connections on port {}{place}",
                if closed { "listened" } else { "listens" },
                port_text(p)
            ),
            (proto, Some(p)) => format!(
                "{name} {} a {} socket on port {}{place}",
                has(closed),
                proto.label(),
                port_text(p)
            ),
            (proto, None) => format!(
                "{name} {} a {} socket that is not bound to a port",
                has(closed),
                proto.label()
            ),
        }
    };
    if closed {
        format!("{text}. It is closed.")
    } else {
        format!("{text}.")
    }
}

fn has(closed: bool) -> &'static str {
    if closed { "had" } else { "has" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::Tracker;
    use crate::history::tests::{flow, rated, sample};

    const NONE: &[String] = &[];

    fn procs() -> HashMap<i32, ProcInfo> {
        let p = |name: &str, path: &str| ProcInfo {
            name: name.to_string(),
            path: path.to_string(),
            apple: crate::identity::apple_path(path),
        };
        HashMap::from([
            (
                10,
                p(
                    "Google Chrome Helper",
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome Helper",
                ),
            ),
            (20, p("apsd", "/System/Library/PrivateFrameworks/x/apsd")),
            (30, p("node", "/opt/homebrew/bin/node")),
            (40, p("mDNSResponder", "/usr/sbin/mDNSResponder")),
        ])
    }

    /// Ten sockets of four processes, as a tracker holds them after one sample.
    fn conns() -> Vec<Conn> {
        let mut t = Tracker::default();
        t.update(
            &sample(vec![
                // 0, 1: Chrome to two public hosts; 2: Chrome to the router.
                rated(
                    flow(
                        10,
                        "tcp4 192.0.2.10:50000<->198.51.100.7:443",
                        "Established",
                        900,
                        100,
                    ),
                    30.0,
                    10.0,
                ),
                rated(
                    flow(
                        10,
                        "quic6 2001:db8::10.50001<->2001:db8:1::5.443",
                        "",
                        5000,
                        50,
                    ),
                    200.0,
                    0.0,
                ),
                flow(10, "udp4 192.168.1.20:50002<->192.168.1.1:53", "", 80, 40),
                // 3: push, quiet but not idle.
                flow(
                    20,
                    "tcp4 192.0.2.10:50003<->198.51.100.9:5223",
                    "Established",
                    6000,
                    18000,
                ),
                // 4: a dev server; 5: a browser tab talking to it; 6: idle keep-alive.
                flow(30, "tcp4 127.0.0.1:3000<->*:*", "Listen", 0, 0),
                rated(
                    flow(
                        30,
                        "tcp4 127.0.0.1:3000<->127.0.0.1:50004",
                        "Established",
                        10,
                        2000,
                    ),
                    0.0,
                    700.0,
                ),
                flow(
                    30,
                    "tcp4 192.0.2.10:50005<->198.51.100.7:443",
                    "Established",
                    0,
                    0,
                ),
                // 7, 8: what mDNSResponder is bound to; 9: its multicast traffic.
                flow(40, "udp4 *:5353<->*:*", "", 300, 400),
                flow(40, "udp6 *.*<->*.*", "", 0, 0),
                flow(40, "udp4 192.168.1.20:5353<->224.0.0.251:5353", "", 70, 70),
            ]),
            Instant::now(),
        );
        t.conns
    }

    fn names() -> Names {
        Names::from([
            (
                "198.51.100.7".parse().unwrap(),
                Some("web.example.com".to_string()),
            ),
            (
                "2001:db8:1::5".parse().unwrap(),
                Some("web.example.com".to_string()),
            ),
            ("198.51.100.9".parse().unwrap(), None),
        ])
    }

    fn view<'a>(mode: Mode, filters: Filters, folded: &'a HashSet<i32>) -> View<'a> {
        View {
            mode,
            filters,
            tokens: NONE,
            pid: None,
            grouped: false,
            sort: Sort::RATE,
            folded,
            names: None,
        }
    }

    fn idxs(rows: &[Row]) -> Vec<usize> {
        rows.iter()
            .filter_map(|r| match r {
                Row::Conn { idx, .. } => Some(*idx),
                Row::Proc { .. } => None,
            })
            .collect()
    }

    #[test]
    fn the_start_order_is_by_rate_then_by_bytes() {
        let (conns, procs, none) = (conns(), procs(), HashSet::new());
        let rows = build_rows(
            &conns,
            &procs,
            &view(Mode::Connections, Filters::ALL, &none),
        );
        assert_eq!(idxs(&rows), [5, 1, 0, 3, 9, 2, 6]);
    }

    #[test]
    fn the_filters_to_start_with_hide_loopback_and_idle() {
        let (conns, procs, none) = (conns(), procs(), HashSet::new());
        let rows = |filters| {
            let mut got = idxs(&build_rows(
                &conns,
                &procs,
                &view(Mode::Connections, filters, &none),
            ));
            got.sort();
            got
        };
        assert_eq!(rows(Filters::default()), [0, 1, 2, 3, 9]);
        assert_eq!(rows(Filters::ALL), [0, 1, 2, 3, 5, 6, 9]);
        let only = |change: fn(&mut Filters)| {
            let mut f = Filters::ALL;
            change(&mut f);
            rows(f)
        };
        assert_eq!(only(|f| f.loopback = false), [0, 1, 2, 3, 6, 9]);
        // The router and multicast are the local network.
        assert_eq!(only(|f| f.lan = false), [0, 1, 3, 5, 6]);
        assert_eq!(only(|f| f.idle = false), [0, 1, 2, 3, 5, 9]);
        assert_eq!(only(|f| f.apple = false), [0, 1, 2, 5, 6]);
    }

    #[test]
    fn closed_connections_can_be_hidden() {
        let (mut conns, procs, none) = (conns(), procs(), HashSet::new());
        conns[0].closed = Some(Instant::now());
        let mut f = Filters::default();
        let with = idxs(&build_rows(
            &conns,
            &procs,
            &view(Mode::Connections, f, &none),
        ));
        assert!(with.contains(&0));
        f.closed = false;
        let without = idxs(&build_rows(
            &conns,
            &procs,
            &view(Mode::Connections, f, &none),
        ));
        assert!(!without.contains(&0) && without.len() == with.len() - 1);
    }

    #[test]
    fn listening_ports_are_their_own_view_whatever_the_address() {
        let (conns, procs, none) = (conns(), procs(), HashSet::new());
        let mut v = view(Mode::Listening, Filters::default(), &none);
        v.sort = Sort {
            col: Some(Col::Local),
            desc: false,
        };
        // Loopback and idle are not hidden here: a listener has no other end and no bytes.
        assert_eq!(idxs(&build_rows(&conns, &procs, &v)), [8, 7, 4]);
        v.filters.apple = false;
        assert_eq!(idxs(&build_rows(&conns, &procs, &v)), [4]);
    }

    #[test]
    fn grouped_rows_carry_the_sum_of_what_is_listed_under_them() {
        let (conns, procs, mut folded) = (conns(), procs(), HashSet::new());
        let mut v = view(Mode::Connections, Filters::ALL, &folded);
        v.grouped = true;
        let rows = build_rows(&conns, &procs, &v);
        let heads: Vec<(i32, usize, f32, u64)> = rows
            .iter()
            .filter_map(|r| match r {
                Row::Proc {
                    pid, conns, sums, ..
                } => Some((*pid, *conns, sums.rate(), sums.total())),
                Row::Conn { .. } => None,
            })
            .collect();
        assert_eq!(
            heads,
            [
                (30, 2, 700.0, 2010),
                (10, 3, 240.0, 6170),
                (20, 1, 0.0, 24000),
                (40, 1, 0.0, 140)
            ]
        );
        // Each process is followed by its own connections, in the same order.
        assert_eq!(rows.len(), 4 + 7);
        assert_eq!(idxs(&rows), [5, 6, 1, 0, 2, 3, 9]);
        assert!(matches!(
            rows[1],
            Row::Conn {
                idx: 5,
                nested: true
            }
        ));

        folded.insert(10);
        let mut v = view(Mode::Connections, Filters::ALL, &folded);
        v.grouped = true;
        let rows = build_rows(&conns, &procs, &v);
        assert_eq!(idxs(&rows), [5, 6, 3, 9]);
        assert!(rows.iter().any(|r| matches!(
            r,
            Row::Proc { pid: 10, conns: 3, open: false, sums, .. } if sums.total_in == 5980
        )));
    }

    #[test]
    fn a_hidden_connection_does_not_count_towards_its_process() {
        let (conns, procs, none) = (conns(), procs(), HashSet::new());
        let mut v = view(Mode::Connections, Filters::default(), &none);
        v.grouped = true;
        let rows = build_rows(&conns, &procs, &v);
        // node only has a loopback and an idle connection: it is not listed at all.
        assert!(!rows.iter().any(|r| matches!(r, Row::Proc { pid: 30, .. })));
        assert_eq!(
            rows.iter()
                .filter(|r| matches!(r, Row::Proc { .. }))
                .count(),
            3
        );
    }

    #[test]
    fn sorting_by_a_column() {
        let (conns, procs, none, names) = (conns(), procs(), HashSet::new(), names());
        let mut v = view(Mode::Connections, Filters::ALL, &none);
        v.names = Some(&names);
        let mut by = |col, desc| {
            v.sort = Sort {
                col: Some(col),
                desc,
            };
            idxs(&build_rows(&conns, &procs, &v))
        };
        assert_eq!(by(Col::TotalOut, true)[..3], [3, 5, 0]);
        assert_eq!(by(Col::TotalIn, false)[..2], [6, 5]);
        assert_eq!(by(Col::Process, false), [3, 0, 2, 1, 9, 5, 6]);
        // Named hosts first, by name; then addresses.
        assert_eq!(by(Col::Remote, false), [5, 0, 6, 1, 2, 3, 9]);
        assert_eq!(by(Col::Proto, false)[..4], [0, 3, 5, 6]);
        assert_eq!(by(Col::Proto, true)[0], 1);
        assert_eq!(by(Col::Local, false)[0], 5);
    }

    #[test]
    fn search_is_flat_and_finds_process_host_address_port_and_state() {
        let (conns, procs, none, names) = (conns(), procs(), HashSet::new(), names());
        let find = |text: &str, names: Option<&Names>| {
            let tokens: Vec<String> = text.split_whitespace().map(str::to_lowercase).collect();
            let mut v = view(Mode::Connections, Filters::ALL, &none);
            v.grouped = true;
            v.tokens = &tokens;
            v.names = names;
            let rows = build_rows(&conns, &procs, &v);
            assert!(
                rows.iter()
                    .all(|r| matches!(r, Row::Conn { nested: false, .. }))
            );
            let mut got = idxs(&rows);
            got.sort();
            got
        };
        assert_eq!(find("chrome", None), [0, 1, 2]);
        assert_eq!(find("CHROME quic", None), [1]);
        assert_eq!(find("198.51.100.7", None), [0, 6]);
        assert_eq!(find("2001:db8:1::5", None), [1]);
        assert_eq!(find(":5223", None), [3]);
        assert_eq!(find("apple push", None), [3]);
        assert_eq!(find("https node", None), [6]);
        assert_eq!(find("localhost", None), [5]);
        assert_eq!(find("multicast", None), [9]);
        assert_eq!(find("established en0 tcp", None), [0, 3, 5, 6]);
        // The pid.
        assert_eq!(find("40 mdns", None), [9]);
        // A host name is found once it is known, and only while names are on.
        assert_eq!(find("web.example", Some(&names)), [0, 1, 6]);
        assert_eq!(find("web.example", None), Vec::<usize>::new());
        assert_eq!(find("nosuchthing", Some(&names)), Vec::<usize>::new());
    }

    #[test]
    fn one_process_only() {
        let (conns, procs, none) = (conns(), procs(), HashSet::new());
        let mut v = view(Mode::Connections, Filters::ALL, &none);
        v.pid = Some(30);
        assert_eq!(idxs(&build_rows(&conns, &procs, &v)), [5, 6]);
        v.mode = Mode::Listening;
        assert_eq!(idxs(&build_rows(&conns, &procs, &v)), [4]);
    }

    #[test]
    fn hosts_add_up_every_connection_to_them() {
        let (conns, procs, none, names) = (conns(), procs(), HashSet::new(), names());
        let mut v = view(Mode::Hosts, Filters::ALL, &none);
        let bare = build_hosts(&conns, &procs, &v);
        // Without names every address is its own host.
        assert_eq!(bare.len(), 6);
        assert_eq!(bare[0].host, "localhost");
        assert!(bare[0].named && bare[0].class == Class::Loopback);
        let web = bare.iter().find(|h| h.host == "198.51.100.7").unwrap();
        assert_eq!(
            (web.pids.as_slice(), web.conns.as_slice()),
            (&[10, 30][..], &[0, 6][..])
        );
        assert_eq!(
            (web.sums.rate_in, web.sums.total_in, web.sums.total_out),
            (30.0, 900, 100)
        );

        v.names = Some(&names);
        let named = build_hosts(&conns, &procs, &v);
        assert_eq!(named.len(), 5);
        let web = named.iter().find(|h| h.host == "web.example.com").unwrap();
        assert_eq!(web.addrs.len(), 2);
        assert_eq!((web.pids.len(), web.conns.len()), (2, 3));
        assert_eq!((web.sums.rate(), web.sums.total()), (240.0, 6050));
        // The address that has no name stays an address.
        assert!(named.iter().any(|h| h.host == "198.51.100.9" && !h.named));

        v.sort = Sort {
            col: Some(Col::Conns),
            desc: true,
        };
        assert_eq!(build_hosts(&conns, &procs, &v)[0].host, "web.example.com");
        v.filters = Filters::default();
        let fewer = build_hosts(&conns, &procs, &v);
        assert!(fewer.iter().all(|h| h.host != "localhost"));
        assert_eq!(fewer.iter().find(|h| h.named).unwrap().conns, [0, 1]);
    }

    #[test]
    fn sentences() {
        let conns = conns();
        assert_eq!(
            sentence(&conns[0], "Google Chrome", Some("web.example.com")),
            "Google Chrome has an established TCP connection to web.example.com (198.51.100.7) on port 443 (https) over en0."
        );
        assert_eq!(
            sentence(&conns[1], "Google Chrome", None),
            "Google Chrome has a QUIC connection to 2001:db8:1::5 on port 443 (https) over en0."
        );
        assert_eq!(
            sentence(&conns[2], "Google Chrome", None),
            "Google Chrome exchanges UDP datagrams with 192.168.1.1 on port 53 (dns) over en0."
        );
        assert_eq!(
            sentence(&conns[4], "node", None),
            "node listens for TCP connections on port 3000 on 127.0.0.1, which only this Mac can reach."
        );
        assert_eq!(
            sentence(&conns[7], "mDNSResponder", None),
            "mDNSResponder has a UDP socket on port 5353 (mdns) on every address of this Mac."
        );
        assert_eq!(
            sentence(&conns[8], "mDNSResponder", None),
            "mDNSResponder has a UDP socket that is not bound to a port."
        );
        let mut closed = conns[0].clone();
        closed.closed = Some(Instant::now());
        assert_eq!(
            sentence(&closed, "Google Chrome", None),
            "Google Chrome had a TCP connection to 198.51.100.7 on port 443 (https) over en0. It is closed."
        );
        let mut ssh = conns[0].clone();
        ssh.key.local.port = Some(22);
        ssh.key.remote.port = Some(52814);
        assert_eq!(
            sentence(&ssh, "sshd-session", None),
            "sshd-session has an established TCP connection from 198.51.100.7 to port 22 (ssh) of this Mac over en0."
        );
        let mut closing = conns[3].clone();
        closing.state = "CloseWait".to_string();
        assert_eq!(
            sentence(&closing, "apsd", None),
            "apsd has a TCP connection in state CloseWait to 198.51.100.9 on port 5223 (apple push) over en0."
        );
    }

    #[test]
    fn small_texts() {
        let conns = conns();
        assert_eq!(proto_text(&conns[0]), "TCP 4");
        assert_eq!(proto_text(&conns[1]), "QUIC 6");
        assert_eq!(port_text(443), "443 (https)");
        assert_eq!(port_text(50000), "50000");
        assert_eq!(age_text(Duration::from_secs(12), false), "12 s");
        assert_eq!(age_text(Duration::from_secs(200), true), "3 min+");
        assert_eq!(age_text(Duration::from_secs(7300), false), "2 h");
        assert_eq!(age_text(Duration::from_secs(200_000), false), "2 d");
        assert_eq!(
            host_name("127.0.0.1".parse().unwrap(), None),
            Some("localhost")
        );
        assert_eq!(host_name("::1".parse().unwrap(), None), Some("localhost"));
        assert_eq!(host_name("198.51.100.7".parse().unwrap(), None), None);
        let names = names();
        assert_eq!(
            host_name("198.51.100.7".parse().unwrap(), Some(&names)),
            Some("web.example.com")
        );
        assert_eq!(
            host_name("198.51.100.9".parse().unwrap(), Some(&names)),
            None
        );
    }
}
