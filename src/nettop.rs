//! Every socket of every process, read from Apple's `nettop`. macOS has no public API for
//! this; nettop is the supported front end to the private one Activity Monitor uses. It runs
//! without root and covers the processes of all users.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

/// On Linux the same sample comes from /proc (src/procnet.rs).
#[cfg(target_os = "linux")]
pub use crate::procnet::measure;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
    /// nettop lists QUIC apart from the UDP it travels in.
    Quic,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
            Proto::Quic => "QUIC",
        }
    }
}

/// One end of a flow. None is nettop's `*`: any address, or no port yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub addr: Option<IpAddr>,
    pub port: Option<u16>,
}

impl Endpoint {
    /// "192.0.2.10:443", "[2001:db8::1]:443", "*:5353".
    pub fn text(&self) -> String {
        let port = self.port.map_or("*".to_string(), |p| p.to_string());
        match self.addr {
            Some(IpAddr::V6(a)) => format!("[{a}]:{port}"),
            Some(IpAddr::V4(a)) => format!("{a}:{port}"),
            None => format!("*:{port}"),
        }
    }
}

/// What tells one flow from another across samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub pid: i32,
    pub proto: Proto,
    pub v6: bool,
    pub local: Endpoint,
    pub remote: Endpoint,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Flow {
    pub key: Key,
    pub iface: String,
    /// "Established", "Listen", …; empty for UDP.
    pub state: String,
    /// Since the flow began. A listening socket has no counters: zero.
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// One of the two blocks nettop prints.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Block {
    /// nettop's name for each pid, cut to 15 characters.
    pub names: HashMap<i32, String>,
    pub flows: Vec<Flow>,
}

/// A flow with what it moved during the measuring window.
#[derive(Clone, Debug, PartialEq)]
pub struct Measured {
    pub flow: Flow,
    /// Bytes per second.
    pub rate_in: f32,
    pub rate_out: f32,
}

#[derive(Debug, Default, PartialEq)]
pub struct Sample {
    pub names: HashMap<i32, String>,
    pub flows: Vec<Measured>,
}

/// One nettop run: it prints every flow with its totals, waits `secs` seconds, prints them
/// again and exits. Run to completion each time because nettop only flushes a pipe when its
/// buffer fills, which would deliver a long-lived stream many seconds late.
#[cfg(target_os = "macos")]
pub fn measure(secs: u64) -> Option<Sample> {
    let mut nettop = Command::new("/usr/bin/nettop");
    nettop
        .args([
            "-x",
            "-n",
            "-L",
            "2",
            "-J",
            "interface,state,bytes_in,bytes_out",
            "-s",
        ])
        .arg(secs.to_string());
    let out = with_open_stdin(&mut nettop)?;
    if !out.status.success() {
        return None;
    }
    let (first, second) = parse(&String::from_utf8_lossy(&out.stdout))?;
    Some(diff(&first, second, secs))
}

/// Runs `command` to the end with its output captured and a stdin that stays open until it exits.
/// nettop reads stdin while it logs: from /dev/null or a closed pipe it reads end-of-file in a
/// tight loop and burns more than a whole core for as long as it runs.
#[cfg(target_os = "macos")]
fn with_open_stdin(command: &mut Command) -> Option<std::process::Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdin = child.stdin.take();
    let out = child.wait_with_output().ok();
    drop(stdin);
    out
}

/// The two blocks of `nettop -x -n -L 2`. Each starts with a ",interface,state,…" header;
/// None when there are not two, which is not a measurement.
pub fn parse(out: &str) -> Option<(Block, Block)> {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in out.lines() {
        if line.starts_with(',') {
            blocks.push(Vec::new());
        } else if let Some(block) = blocks.last_mut() {
            block.push(line);
        }
    }
    let second = blocks.pop()?;
    let first = blocks.pop()?;
    Some((parse_block(&first), parse_block(&second)))
}

/// A process row followed by the rows of its flows, again and again.
pub fn parse_block(lines: &[&str]) -> Block {
    let mut block = Block::default();
    let mut index: HashMap<Key, usize> = HashMap::new();
    let mut pid = None;
    for line in lines {
        // Exactly one trailing comma: a listening row ends in ",Listen,,," with empty counters.
        let line = line.strip_suffix(',').unwrap_or(line);
        // From the right: a process name may itself contain commas.
        let mut fields = line.rsplitn(5, ',');
        let (Some(bytes_out), Some(bytes_in), Some(state), Some(iface), Some(what)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if let Some((proto, v6, local, remote)) = parse_flow(what) {
            let Some(pid) = pid else { continue };
            let key = Key {
                pid,
                proto,
                v6,
                local,
                remote,
            };
            let (bytes_in, bytes_out) = (
                bytes_in.parse().unwrap_or(0),
                bytes_out.parse().unwrap_or(0),
            );
            // Several sockets of one process can have the same ends, such as UDP sockets
            // that are not bound yet: they are counted as one.
            match index.get(&key) {
                Some(&at) => {
                    block.flows[at].bytes_in += bytes_in;
                    block.flows[at].bytes_out += bytes_out;
                }
                None => {
                    index.insert(key, block.flows.len());
                    block.flows.push(Flow {
                        key,
                        iface: iface.to_string(),
                        state: state.to_string(),
                        bytes_in,
                        bytes_out,
                    });
                }
            }
        } else if let Some((name, id)) = parse_process(what) {
            block.names.insert(id, name.to_string());
            pid = Some(id);
        } else {
            // Not knowing whose they are, the flows that follow belong to nobody.
            pid = None;
        }
    }
    block
}

/// "Google Chrome H.38058": the name, which may hold dots and spaces, and the pid.
pub fn parse_process(what: &str) -> Option<(&str, i32)> {
    let (name, pid) = what.rsplit_once('.')?;
    let pid = pid.parse().ok().filter(|&pid| pid >= 0)?;
    Some((name, pid))
}

/// "tcp4 192.0.2.10:62065<->198.51.100.7:5223" or "udp6 *.5353<->*.*": protocol, whether
/// it is IPv6, the local and the remote end.
pub fn parse_flow(what: &str) -> Option<(Proto, bool, Endpoint, Endpoint)> {
    let (kind, ends) = what.split_once(' ')?;
    let (proto, v6) = match kind {
        "tcp4" => (Proto::Tcp, false),
        "tcp6" => (Proto::Tcp, true),
        "udp4" => (Proto::Udp, false),
        "udp6" => (Proto::Udp, true),
        "quic4" => (Proto::Quic, false),
        "quic6" => (Proto::Quic, true),
        _ => return None,
    };
    let (local, remote) = ends.split_once("<->")?;
    Some((
        proto,
        v6,
        parse_endpoint(local, v6)?,
        parse_endpoint(remote, v6)?,
    ))
}

/// nettop writes IPv4 ends as `address:port` and IPv6 ends as `address.port`, since the
/// address is full of colons. Either part can be `*`.
pub fn parse_endpoint(text: &str, v6: bool) -> Option<Endpoint> {
    let colon = || {
        let (addr, port) = text.rsplit_once(':')?;
        let addr = match addr {
            "*" => None,
            a => Some(IpAddr::V4(a.parse::<Ipv4Addr>().ok()?)),
        };
        Some(Endpoint {
            addr,
            port: parse_port(port)?,
        })
    };
    let dot = || {
        let (addr, port) = text.rsplit_once('.')?;
        let addr = match addr {
            "*" => None,
            // A link-local address may name its interface: fe80::1%en0.
            a => Some(IpAddr::V6(a.split('%').next()?.parse::<Ipv6Addr>().ok()?)),
        };
        Some(Endpoint {
            addr,
            port: parse_port(port)?,
        })
    };
    // The other form is tried too, in case a version of nettop writes it.
    if v6 {
        dot().or_else(colon)
    } else {
        colon().or_else(dot)
    }
}

fn parse_port(text: &str) -> Option<Option<u16>> {
    match text {
        "*" => Some(None),
        p => Some(Some(p.parse().ok()?)),
    }
}

/// What moved between the two blocks. Both hold totals since each flow began, so the rate
/// is their difference; a flow that is only in the second began during the window.
pub fn diff(first: &Block, second: Block, secs: u64) -> Sample {
    let before: HashMap<&Key, (u64, u64)> = first
        .flows
        .iter()
        .map(|f| (&f.key, (f.bytes_in, f.bytes_out)))
        .collect();
    let secs = secs.max(1) as f32;
    let flows = second
        .flows
        .into_iter()
        .map(|flow| {
            let (was_in, was_out) = before.get(&flow.key).copied().unwrap_or((0, 0));
            Measured {
                rate_in: flow.bytes_in.saturating_sub(was_in) as f32 / secs,
                rate_out: flow.bytes_out.saturating_sub(was_out) as f32 / secs,
                flow,
            }
        })
        .collect();
    Sample {
        names: second.names,
        flows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[cfg(target_os = "macos")]
    #[test]
    fn the_program_sees_its_stdin_open_until_it_exits() {
        // cat waits on an open stdin and ends at once on a closed one. sh gives a background job
        // /dev/null for stdin, so cat gets the real one through fd 3.
        let script = "exec 3<&0; cat <&3 >/dev/null & sleep 0.3; \
                      kill -0 $! 2>/dev/null && echo open; kill $! 2>/dev/null";
        let out = with_open_stdin(Command::new("/bin/sh").args(["-c", script])).unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "open");
    }

    fn end(text: &str, v6: bool) -> Endpoint {
        parse_endpoint(text, v6).unwrap()
    }

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    const OUT: &str = "\
,interface,state,bytes_in,bytes_out,
apsd.576,,,6659,18534,
tcp4 192.0.2.10:62065<->198.51.100.7:5223,en0,Established,6659,18534,
Google Chrome H.38058,,,289771,459315,
tcp6 2001:db8::10.61000<->2001:db8:1::5.443,en0,Established,1000,500,
udp6 2001:db8::10.61001<->2001:db8:1::5.443,en0,,200,100,
quic6 2001:db8::10.61002<->2001:db8:1::6.443,en0,,2496,2796,
mDNSResponder.703,,,126757970,22384283,
udp4 *:5353<->*:*,en0,,300,400,
udp6 *.5353<->*.*,en0,,126757970,22384283,
udp6 *.*<->*.*,,,,,
udp6 *.*<->*.*,,,,,
node.4242,,,0,0,
tcp4 127.0.0.1:3000<->*:*,lo0,Listen,,,
tcp6 *.3000<->*.*,,Listen,,,
My, App v1.2.99,,,10,20,
udp4 *:49502<->*:*,lo0,,0,8002,
,interface,state,bytes_in,bytes_out,
apsd.576,,,7659,18534,
tcp4 192.0.2.10:62065<->198.51.100.7:5223,en0,Established,7659,18534,
Google Chrome H.38058,,,289771,459315,
tcp6 2001:db8::10.61000<->2001:db8:1::5.443,en0,Established,1000,2500,
tcp4 192.0.2.10:62100<->198.51.100.9:443,en0,Established,4000,600,
mDNSResponder.703,,,126757970,22384283,
udp4 *:5353<->*:*,en0,,300,400,
node.4242,,,0,0,
tcp4 127.0.0.1:3000<->*:*,lo0,Listen,,,
";

    #[test]
    fn process_rows() {
        assert_eq!(parse_process("apsd.576"), Some(("apsd", 576)));
        assert_eq!(
            parse_process("Google Chrome H.38058"),
            Some(("Google Chrome H", 38058))
        );
        // A name cut off at a space, and names that hold dots.
        assert_eq!(
            parse_process("Docker Desktop .13291"),
            Some(("Docker Desktop ", 13291))
        );
        assert_eq!(
            parse_process("io.example.ip.34217"),
            Some(("io.example.ip", 34217))
        );
        assert_eq!(
            parse_process("python3.13.99088"),
            Some(("python3.13", 99088))
        );
        assert_eq!(parse_process("no pid here"), None);
        assert_eq!(parse_process("name.notanumber"), None);
    }

    #[test]
    fn ipv4_flow_rows() {
        let (proto, v6, local, remote) =
            parse_flow("tcp4 192.0.2.10:62065<->198.51.100.7:5223").unwrap();
        assert_eq!((proto, v6), (Proto::Tcp, false));
        assert_eq!((local.addr, local.port), (ip("192.0.2.10"), Some(62065)));
        assert_eq!((remote.addr, remote.port), (ip("198.51.100.7"), Some(5223)));
        let (proto, _, local, remote) =
            parse_flow("udp4 192.0.2.10:123<->198.51.100.1:123").unwrap();
        assert_eq!(proto, Proto::Udp);
        assert_eq!((local.port, remote.port), (Some(123), Some(123)));
    }

    #[test]
    fn ipv6_flow_rows_write_the_port_after_a_dot() {
        let (proto, v6, local, remote) =
            parse_flow("tcp6 2001:db8::10.61000<->2001:db8:1::5.443").unwrap();
        assert_eq!((proto, v6), (Proto::Tcp, true));
        assert_eq!((local.addr, local.port), (ip("2001:db8::10"), Some(61000)));
        assert_eq!((remote.addr, remote.port), (ip("2001:db8:1::5"), Some(443)));
        let (proto, v6, ..) = parse_flow("udp6 2001:db8::10.61001<->2001:db8:1::.443").unwrap();
        assert_eq!((proto, v6), (Proto::Udp, true));
        let (proto, ..) = parse_flow("quic6 2001:db8::10.61002<->2001:db8:1::6.443").unwrap();
        assert_eq!(proto, Proto::Quic);
        // With an interface, and an IPv4 address inside an IPv6 socket.
        assert_eq!(end("fe80::1%en0.5353", true).addr, ip("fe80::1"));
        assert_eq!(
            end("::ffff:192.0.2.1.443", true),
            Endpoint {
                addr: ip("::ffff:192.0.2.1"),
                port: Some(443)
            }
        );
    }

    #[test]
    fn wildcard_and_listening_rows() {
        let any = Endpoint {
            addr: None,
            port: None,
        };
        let (_, _, local, remote) = parse_flow("udp4 *:49502<->*:*").unwrap();
        assert_eq!((local.addr, local.port, remote), (None, Some(49502), any));
        let (_, v6, local, remote) = parse_flow("tcp6 *.59699<->*.*").unwrap();
        assert!(v6);
        assert_eq!((local.addr, local.port, remote), (None, Some(59699), any));
        let (.., local, remote) = parse_flow("udp6 *.*<->*.*").unwrap();
        assert_eq!((local, remote), (any, any));
        let (.., local, remote) = parse_flow("tcp4 127.0.0.1:3000<->*:*").unwrap();
        assert_eq!(
            (local.addr, local.port, remote),
            (ip("127.0.0.1"), Some(3000), any)
        );
        let (.., local, _) = parse_flow("tcp6 2001:db8::10.58140<->*.*").unwrap();
        assert_eq!((local.addr, local.port), (ip("2001:db8::10"), Some(58140)));
    }

    #[test]
    fn either_form_is_read_whatever_the_family() {
        assert_eq!(end("192.0.2.10:443", true), end("192.0.2.10:443", false));
        assert_eq!(end("2001:db8::1.443", false), end("2001:db8::1.443", true));
        assert_eq!(end("*:80", true), end("*.80", true));
    }

    #[test]
    fn what_is_not_a_flow() {
        assert_eq!(parse_flow("apsd.576"), None);
        assert_eq!(parse_flow("Screen Sharing.3094"), None);
        assert_eq!(parse_flow("tcp4 nonsense"), None);
        assert_eq!(parse_flow("tcp4 192.0.2.10:x<->198.51.100.7:5223"), None);
        assert_eq!(parse_flow("sctp4 192.0.2.10:1<->198.51.100.7:2"), None);
        assert_eq!(parse_endpoint("300.1.1.1:80", false), None);
    }

    #[test]
    fn endpoints_as_text() {
        assert_eq!(end("192.0.2.10:443", false).text(), "192.0.2.10:443");
        assert_eq!(end("2001:db8::1.443", true).text(), "[2001:db8::1]:443");
        assert_eq!(end("*:5353", false).text(), "*:5353");
        assert_eq!(end("*.*", true).text(), "*:*");
    }

    #[test]
    fn a_block_gives_every_flow_to_the_process_above_it() {
        let (first, second) = parse(OUT).unwrap();
        assert_eq!(first.names.len(), 5);
        assert_eq!(first.names[&576], "apsd");
        assert_eq!(first.names[&38058], "Google Chrome H");
        assert_eq!(first.names[&99], "My, App v1.2");
        // The two unbound UDP sockets of mDNSResponder are one row.
        assert_eq!(first.flows.len(), 10);
        let of = |pid: i32| first.flows.iter().filter(|f| f.key.pid == pid).count();
        assert_eq!(
            (of(576), of(38058), of(703), of(4242), of(99)),
            (1, 3, 3, 2, 1)
        );
        let push = &first.flows[0];
        assert_eq!(
            (
                push.iface.as_str(),
                push.state.as_str(),
                push.bytes_in,
                push.bytes_out
            ),
            ("en0", "Established", 6659, 18534)
        );
        let listen = first.flows.iter().find(|f| f.state == "Listen").unwrap();
        assert_eq!(
            (listen.key.pid, listen.bytes_in, listen.bytes_out),
            (4242, 0, 0)
        );
        assert_eq!(listen.iface, "lo0");
        let last = first.flows.last().unwrap();
        assert_eq!((last.key.pid, last.bytes_out), (99, 8002));
        assert_eq!(second.flows.len(), 5);
    }

    #[test]
    fn two_blocks_are_a_measurement_and_one_is_not() {
        assert!(parse(OUT).is_some());
        assert!(parse(",interface,state,bytes_in,bytes_out,\napsd.576,,,1,2,\n").is_none());
        assert!(parse("").is_none());
        assert!(parse("nettop: something went wrong\n").is_none());
    }

    #[test]
    fn the_rate_is_the_difference_between_the_blocks() {
        let (first, second) = parse(OUT).unwrap();
        let sample = diff(&first, second, 2);
        assert_eq!(sample.names.len(), 4);
        let by_port = |port: u16| {
            sample
                .flows
                .iter()
                .find(|m| m.flow.key.local.port == Some(port))
                .unwrap()
        };
        let push = by_port(62065);
        assert_eq!((push.rate_in, push.rate_out), (500.0, 0.0));
        assert_eq!((push.flow.bytes_in, push.flow.bytes_out), (7659, 18534));
        let web = by_port(61000);
        assert_eq!((web.rate_in, web.rate_out), (0.0, 1000.0));
        // Began during the window: everything it moved, it moved in the window.
        let new = by_port(62100);
        assert_eq!((new.rate_in, new.rate_out), (2000.0, 300.0));
        let listen = by_port(3000);
        assert_eq!((listen.rate_in, listen.rate_out), (0.0, 0.0));
        // Gone in the second block: not in the sample.
        assert!(sample.flows.iter().all(|m| m.flow.key.pid != 99));
    }

    #[test]
    fn a_real_run_lists_at_least_one_process() {
        let sample = measure(1).expect("nettop runs without root");
        assert!(!sample.names.is_empty());
        assert!(!sample.flows.is_empty());
        assert!(
            sample
                .flows
                .iter()
                .all(|m| sample.names.contains_key(&m.flow.key.pid))
        );
    }

    #[test]
    fn a_listener_and_a_connection_of_this_test_are_seen() {
        let me = std::process::id() as i32;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let client_port = client.local_addr().unwrap().port();
        client.write_all(b"relay").unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).unwrap();

        let loopback = |e: &Endpoint| e.addr == ip("127.0.0.1");
        let mut seen = (false, false, false);
        // nettop may be a moment behind the kernel: look again rather than fail at once.
        for _ in 0..5 {
            let sample = measure(1).expect("nettop runs without root");
            let mine: Vec<&Flow> = sample
                .flows
                .iter()
                .map(|m| &m.flow)
                .filter(|f| f.key.pid == me && f.key.proto == Proto::Tcp)
                .collect();
            seen.0 |= mine.iter().any(|f| {
                f.state == "Listen"
                    && loopback(&f.key.local)
                    && f.key.local.port == Some(port)
                    && f.key.remote.addr.is_none()
            });
            let established = |from: u16, to: u16| {
                mine.iter().any(|f| {
                    f.state == "Established"
                        && loopback(&f.key.local)
                        && loopback(&f.key.remote)
                        && f.key.local.port == Some(from)
                        && f.key.remote.port == Some(to)
                })
            };
            seen.1 |= established(client_port, port);
            seen.2 |= established(port, client_port);
            if seen == (true, true, true) {
                break;
            }
        }
        assert!(seen.0, "the listening port of this test is listed");
        assert!(seen.1, "the client end of the connection is listed");
        assert!(seen.2, "the accepted end of the connection is listed");
        drop((client, server, listener));
    }
}
