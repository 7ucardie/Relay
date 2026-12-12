//! `relay-cli`: every network connection and listening port, per process, on the command line. A
//! table, or JSON with `--json`. It only reads, and asks DNS for host names only with `--names`.

use crate::addr;
use crate::dns;
use crate::nettop::{self, Endpoint, Measured};
use crate::sampler::{self, ProcInfo};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::process::ExitCode;

const HELP: &str = "\
relay-cli: who this Mac talks to, per process

Usage: relay-cli [options] [search]

Without an option it lists every connection and listening port, the busiest first, with the
process, the addresses, the state and the traffic per second, measured over one second.
A search keeps the rows whose process, path, address or host name contains it.

  --names          look up host names (reverse DNS); asks the configured DNS server
  --no-addresses   leave out the addresses and host names: process, ports and traffic only
  --listening      only listening ports
  --sort KEY       total (default), in, out, process, pid or remote
  -n, --top N      how many rows (default 20, 0 for all)
  --json           JSON instead of a table
  -h, --help       this help
  -V, --version    the version

It only reads: it never blocks or closes a connection, and never asks who owns an address.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    Total,
    In,
    Out,
    Process,
    Pid,
    Remote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    pub search: Option<String>,
    pub names: bool,
    pub addresses: bool,
    pub listening: bool,
    pub sort: Sort,
    /// 0 is every row.
    pub top: usize,
    pub json: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Opts),
    Help,
    Version,
}

pub fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut o = Opts {
        search: None,
        names: false,
        addresses: true,
        listening: false,
        sort: Sort::Total,
        top: 20,
        json: false,
    };
    let mut it = args.iter();
    let mut only_search = false;
    while let Some(a) = it.next() {
        if only_search || !a.starts_with('-') || a == "-" {
            if o.search.replace(a.clone()).is_some() {
                return Err("give one search".into());
            }
            continue;
        }
        match a.as_str() {
            "--" => only_search = true,
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            "--names" => o.names = true,
            "--no-addresses" => o.addresses = false,
            "--listening" => o.listening = true,
            "--json" => o.json = true,
            "--sort" => o.sort = sort_key(it.next().ok_or("--sort needs a key")?)?,
            "-n" | "--top" => {
                let v = it.next().ok_or(format!("{a} needs a number"))?;
                o.top = v
                    .parse()
                    .map_err(|_| format!("{a} needs a number, not {v:?}"))?;
            }
            _ => match a.strip_prefix("--sort=") {
                Some(v) => o.sort = sort_key(v)?,
                None => return Err(format!("unknown option {a}")),
            },
        }
    }
    if !o.addresses {
        // Names are addresses too.
        o.names = false;
    }
    Ok(Parsed::Run(o))
}

fn sort_key(v: &str) -> Result<Sort, String> {
    Ok(match v {
        "total" => Sort::Total,
        "in" => Sort::In,
        "out" => Sort::Out,
        "process" => Sort::Process,
        "pid" => Sort::Pid,
        "remote" => Sort::Remote,
        _ => {
            return Err(format!(
                "--sort is total, in, out, process, pid or remote, not {v:?}"
            ));
        }
    })
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse(&args) {
        Ok(Parsed::Run(o)) => o,
        Ok(Parsed::Help) => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("relay-cli {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("relay-cli: {e}\nTry relay-cli --help.");
            return ExitCode::from(2);
        }
    };
    match run(&opts) {
        Ok(out) => {
            // A closed pipe (`| head`) is not an error worth a message.
            let _ = std::io::stdout().lock().write_all(out.as_bytes());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("relay-cli: {e}");
            ExitCode::FAILURE
        }
    }
}

/// What the command line prints for these arguments, for a host that serves it from its own
/// process: the Patina suite's MCP server. Help and version are for a terminal and are refused.
pub fn output(args: &[String]) -> Result<String, String> {
    match parse(args)? {
        Parsed::Run(opts) => run(&opts),
        Parsed::Help | Parsed::Version => Err("help and version are for the terminal".into()),
    }
}

fn run(opts: &Opts) -> Result<String, String> {
    let sample = nettop::measure(1).ok_or("nettop could not be read")?;
    let procs: HashMap<i32, ProcInfo> = sample
        .names
        .iter()
        .map(|(&pid, short)| (pid, sampler::identify(pid, short)))
        .collect();
    let names = if opts.names {
        lookups(&sample.flows)
    } else {
        HashMap::new()
    };
    let rows = select(&sample.flows, &procs, &names, opts);
    Ok(if opts.json {
        json(&rows, opts)
    } else {
        text(&rows, opts)
    })
}

/// Reverse DNS for the addresses that have a name worth asking for, four at a time, as the window
/// does: never loopback, wildcard, multicast or link-local.
fn lookups(flows: &[Measured]) -> HashMap<IpAddr, String> {
    let mut addrs: Vec<IpAddr> = flows
        .iter()
        .filter_map(|m| m.flow.key.remote.addr)
        .filter(|a| addr::resolvable(*a))
        .collect();
    addrs.sort();
    addrs.dedup();
    let mut found = HashMap::new();
    for chunk in addrs.chunks(4) {
        let names: Vec<Option<String>> = std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|a| s.spawn(move || dns::lookup(*a)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        });
        for (a, n) in chunk.iter().zip(names) {
            if let Some(n) = n {
                found.insert(*a, n);
            }
        }
    }
    found
}

pub struct Row<'a> {
    pub m: &'a Measured,
    pub process: String,
    pub path: String,
    pub host: Option<&'a str>,
}

impl Row<'_> {
    fn total(&self) -> f32 {
        self.m.rate_in + self.m.rate_out
    }
    fn listening(&self) -> bool {
        self.m.flow.state.eq_ignore_ascii_case("listen")
    }
}

pub fn select<'a>(
    flows: &'a [Measured],
    procs: &HashMap<i32, ProcInfo>,
    names: &'a HashMap<IpAddr, String>,
    o: &Opts,
) -> Vec<Row<'a>> {
    let needle = o.search.as_deref().map(str::to_lowercase);
    let mut rows: Vec<Row> = flows
        .iter()
        .map(|m| {
            let pid = m.flow.key.pid;
            let (process, path) = procs
                .get(&pid)
                .map_or((pid.to_string(), String::new()), |p| {
                    (p.name.clone(), p.path.clone())
                });
            Row {
                host: m
                    .flow
                    .key
                    .remote
                    .addr
                    .and_then(|a| names.get(&a))
                    .map(String::as_str),
                m,
                process,
                path,
            }
        })
        .filter(|r| !o.listening || r.listening())
        .filter(|r| {
            needle.as_deref().is_none_or(|n| {
                let mut hay = vec![r.process.to_lowercase(), r.path.to_lowercase()];
                if o.addresses {
                    hay.push(r.m.flow.key.remote.text());
                    hay.extend(r.host.map(str::to_lowercase));
                }
                hay.iter().any(|h| h.contains(n))
            })
        })
        .collect();
    rows.sort_by(|a, b| order(a, b, o.sort));
    if o.top > 0 {
        rows.truncate(o.top);
    }
    rows
}

fn order(a: &Row, b: &Row, sort: Sort) -> Ordering {
    let desc = |x: f32, y: f32| y.partial_cmp(&x).unwrap_or(Ordering::Equal);
    let by = match sort {
        Sort::Total => desc(a.total(), b.total()),
        Sort::In => desc(a.m.rate_in, b.m.rate_in),
        Sort::Out => desc(a.m.rate_out, b.m.rate_out),
        Sort::Process => a.process.to_lowercase().cmp(&b.process.to_lowercase()),
        Sort::Pid => a.m.flow.key.pid.cmp(&b.m.flow.key.pid),
        Sort::Remote => a.m.flow.key.remote.cmp(&b.m.flow.key.remote),
    };
    by.then_with(|| a.process.cmp(&b.process))
        .then(a.m.flow.key.cmp(&b.m.flow.key))
}

fn proto(m: &Measured) -> String {
    let k = &m.flow.key;
    format!("{}{}", k.proto.label(), if k.v6 { "6" } else { "4" })
}

fn service(e: &Endpoint) -> Option<&'static str> {
    e.port.and_then(addr::port_name)
}

/// "cdn.example.com:443 https", or the address while no name is known.
fn remote_text(r: &Row) -> String {
    let e = &r.m.flow.key.remote;
    if r.listening() || (e.addr.is_none() && e.port.is_none()) {
        return String::new();
    }
    let place = match (r.host, e.port) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        (None, _) => e.text(),
    };
    match service(e) {
        Some(s) => format!("{place} {s}"),
        None => place,
    }
}

fn port_only(e: &Endpoint) -> String {
    match (e.port, service(e)) {
        (Some(p), Some(s)) => format!(":{p} {s}"),
        (Some(p), None) => format!(":{p}"),
        (None, _) => String::new(),
    }
}

pub fn text(rows: &[Row], o: &Opts) -> String {
    if rows.is_empty() {
        return "No connections.\n".into();
    }
    let head = if o.addresses {
        vec![
            "PID", "IN/s", "OUT/s", "PROCESS", "PROTO", "LOCAL", "REMOTE", "STATE",
        ]
    } else {
        vec![
            "PID",
            "IN/s",
            "OUT/s",
            "PROCESS",
            "PROTO",
            "LOCAL PORT",
            "REMOTE PORT",
            "STATE",
        ]
    };
    let body: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let k = &r.m.flow.key;
            let (local, remote) = if o.addresses {
                (k.local.text(), remote_text(r))
            } else {
                (
                    port_only(&k.local),
                    if r.listening() {
                        String::new()
                    } else {
                        port_only(&k.remote)
                    },
                )
            };
            vec![
                k.pid.to_string(),
                quiet(r.m.rate_in),
                quiet(r.m.rate_out),
                r.process.clone(),
                proto(r.m),
                local,
                remote,
                r.m.flow.state.clone(),
            ]
        })
        .collect();
    table(&head, &body, 3)
}

pub fn json(rows: &[Row], o: &Opts) -> String {
    let items: Vec<String> = rows
        .iter()
        .map(|r| {
            let f = &r.m.flow;
            let k = &f.key;
            let mut s = format!(
                "{{\"pid\":{},\"process\":{},\"path\":{},\"proto\":{},\"state\":{},\"interface\":{},\"rate_in\":{},\"rate_out\":{},\"total_in\":{},\"total_out\":{},\"local_port\":{},\"remote_port\":{},\"service\":{},\"remote_class\":{}",
                k.pid,
                json_str(&r.process),
                json_str(&r.path),
                json_str(&proto(r.m)),
                json_str(&f.state),
                json_str(&f.iface),
                num(r.m.rate_in),
                num(r.m.rate_out),
                f.bytes_in,
                f.bytes_out,
                k.local.port.map_or("null".into(), |p| p.to_string()),
                k.remote.port.map_or("null".into(), |p| p.to_string()),
                service(&k.remote).or(service(&k.local)).map_or("null".into(), json_str),
                k.remote.addr.map_or("null".into(), |a| json_str(addr::classify(a).label()))
            );
            if o.addresses {
                let ip = |e: &Endpoint| e.addr.map_or("null".into(), |a| json_str(&a.to_string()));
                s.push_str(&format!(
                    ",\"local_address\":{},\"remote_address\":{},\"remote_host\":{}",
                    ip(&k.local),
                    ip(&k.remote),
                    r.host.map_or("null".into(), json_str)
                ));
            }
            s.push('}');
            s
        })
        .collect();
    format!(
        "{{\"addresses\":{},\"names\":{},\"connections\":[{}]}}\n",
        o.addresses,
        o.names,
        items.join(",")
    )
}

/// Nothing at all for a trickle, so that real traffic stands out, as in the window.
fn quiet(rate: f32) -> String {
    if rate < 1.0 {
        String::new()
    } else {
        format!("{}/s", size(rate as u64))
    }
}

fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

fn num(v: f32) -> String {
    if v.is_finite() {
        format!("{}", (v as f64 * 100.0).round() / 100.0)
    } else {
        "null".into()
    }
}

/// Columns padded to the widest cell: right-aligned before `text_from`, left after it.
fn table(head: &[&str], rows: &[Vec<String>], text_from: usize) -> String {
    let n = head.len();
    let mut width: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut s = String::new();
        for (c, cell) in cells.iter().enumerate() {
            let pad = " ".repeat(width[c] - cell.chars().count());
            if c > 0 {
                s.push_str("  ");
            }
            if c < text_from {
                s.push_str(&pad);
                s.push_str(cell);
            } else {
                s.push_str(cell);
                if c + 1 < n {
                    s.push_str(&pad);
                }
            }
        }
        s.truncate(s.trim_end().len());
        s.push('\n');
        s
    };
    let mut out = line(head.to_vec());
    for row in rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
    }
    out
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nettop::{Flow, Key, Proto};

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn opts(s: &str) -> Opts {
        match parse(&args(s)).unwrap() {
            Parsed::Run(o) => o,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_options() {
        let o = opts("");
        assert!(!o.names && o.addresses && !o.listening && !o.json);
        assert_eq!((o.sort, o.top), (Sort::Total, 20));
        let o = opts("--names --listening --sort=in -n 0 --json safari");
        assert!(o.names && o.listening && o.json);
        assert_eq!(
            (o.sort, o.top, o.search.as_deref()),
            (Sort::In, 0, Some("safari"))
        );
        // Without addresses there is nothing to name.
        assert!(!opts("--names --no-addresses").names);
        assert_eq!(opts("-- --names").search.as_deref(), Some("--names"));
        for bad in ["a b", "--sort", "--sort fast", "-n", "--block"] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
        assert!(output(&args("--help")).is_err());
    }

    fn end(text: &str) -> Endpoint {
        let (a, p) = text.rsplit_once(':').unwrap();
        Endpoint {
            addr: if a == "*" {
                None
            } else {
                Some(a.trim_matches(['[', ']']).parse().unwrap())
            },
            port: if p == "*" {
                None
            } else {
                Some(p.parse().unwrap())
            },
        }
    }

    fn m(pid: i32, local: &str, remote: &str, state: &str, rin: f32, rout: f32) -> Measured {
        Measured {
            flow: Flow {
                key: Key {
                    pid,
                    proto: Proto::Tcp,
                    v6: false,
                    local: end(local),
                    remote: end(remote),
                },
                iface: "en0".into(),
                state: state.into(),
                bytes_in: 5000,
                bytes_out: 700,
            },
            rate_in: rin,
            rate_out: rout,
        }
    }

    fn fixture() -> (
        Vec<Measured>,
        HashMap<i32, ProcInfo>,
        HashMap<IpAddr, String>,
    ) {
        let flows = vec![
            m(
                10,
                "192.0.2.5:50000",
                "203.0.113.10:443",
                "Established",
                840_000.0,
                2_000.0,
            ),
            m(
                20,
                "192.0.2.5:50001",
                "198.51.100.4:993",
                "Established",
                12_000.0,
                500.0,
            ),
            m(30, "*:3000", "*:*", "Listen", 0.0, 0.0),
        ];
        let procs = [(10, "Safari"), (20, "Mail"), (30, "node")]
            .into_iter()
            .map(|(pid, name)| {
                (
                    pid,
                    ProcInfo {
                        name: name.into(),
                        path: format!("/Applications/{name}.app/Contents/MacOS/{name}"),
                        apple: false,
                    },
                )
            })
            .collect();
        let names = [(
            "203.0.113.10".parse().unwrap(),
            "cdn.example.com".to_string(),
        )]
        .into();
        (flows, procs, names)
    }

    #[test]
    fn selects_sorts_and_filters() {
        let (flows, procs, names) = fixture();
        let pids = |o: &Opts| -> Vec<i32> {
            select(&flows, &procs, &names, o)
                .iter()
                .map(|r| r.m.flow.key.pid)
                .collect()
        };
        assert_eq!(pids(&opts("")), [10, 20, 30]);
        assert_eq!(pids(&opts("--sort process")), [20, 30, 10]);
        assert_eq!(pids(&opts("--listening")), [30]);
        assert_eq!(pids(&opts("-n 1")), [10]);
        assert_eq!(pids(&opts("example.com")), [10]);
        assert_eq!(pids(&opts("198.51.100")), [20]);
        // Without addresses a search cannot find one.
        assert!(pids(&opts("--no-addresses 198.51.100")).is_empty());
    }

    #[test]
    fn text_and_json_with_and_without_addresses() {
        let (flows, procs, names) = fixture();
        let o = opts("");
        let rows = select(&flows, &procs, &names, &o);
        let t = text(&rows, &o);
        assert!(t.starts_with("PID"), "{t}");
        assert!(t.contains("cdn.example.com:443 https"), "{t}");
        assert!(t.contains("198.51.100.4:993 imaps"), "{t}");
        assert!(t.contains("840 KB/s"), "{t}");
        let j = json(&rows, &o);
        assert!(j.contains("\"remote_host\":\"cdn.example.com\""), "{j}");
        assert!(j.contains("\"remote_class\":\"public\""), "{j}");
        assert!(j.contains("\"service\":\"https\""), "{j}");
        let o = opts("--no-addresses");
        let rows = select(&flows, &procs, &names, &o);
        let t = text(&rows, &o);
        assert!(
            !t.contains("203.0.113") && !t.contains("example.com"),
            "{t}"
        );
        assert!(t.contains(":443 https"), "{t}");
        let j = json(&rows, &o);
        assert!(
            !j.contains("203.0.113") && !j.contains("192.0.2") && !j.contains("example.com"),
            "{j}"
        );
        assert!(j.starts_with("{\"addresses\":false,\"names\":false,"));
        assert_eq!(text(&[], &o), "No connections.\n");
    }

    /// Runs Apple's nettop on this Mac, without DNS.
    #[test]
    fn reads_this_mac() {
        let j = output(&args("--json -n 5")).unwrap();
        assert!(
            j.starts_with("{\"addresses\":true,\"names\":false,\"connections\":["),
            "{j}"
        );
    }
}
