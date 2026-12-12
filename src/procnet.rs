//! Linux: every socket from `/proc/net/{tcp,tcp6,udp,udp6}`, and whose it is from the `socket:[inode]`
//! links in `/proc/<pid>/fd`. Linux keeps no per-socket traffic count that an unprivileged program
//! can read, so the rates are zero; and without root only the user's own processes' sockets get a
//! pid: another user's show as pid 0.

use crate::nettop::{Block, Endpoint, Flow, Key, Proto};
#[cfg(target_os = "linux")]
use crate::nettop::{Sample, diff};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One line of a /proc/net table.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub local: Endpoint,
    pub remote: Endpoint,
    pub state: String,
    pub inode: u64,
}

/// "0100007F:1F90" in /proc/net/tcp: the address as the kernel stores it (each 32-bit word in the
/// machine's order, little-endian on every Linux this runs on), the port in hex, big-endian.
pub fn parse_addr(text: &str, v6: bool) -> Option<Endpoint> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip: IpAddr = if v6 {
        if addr.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (w, chunk) in addr.as_bytes().chunks(8).enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            bytes[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if addr.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(word.to_le_bytes()))
    };
    // The kernel's 0.0.0.0, :: and port 0 are nettop's `*`: any address, no port yet.
    Some(Endpoint {
        addr: (!ip.is_unspecified()).then_some(ip),
        port: (port != 0).then_some(port),
    })
}

/// The kernel's TCP states, in nettop's words so the rest of Relay reads them the same.
pub fn tcp_state(hex: &str) -> &'static str {
    match hex {
        "01" => "Established",
        "02" => "SynSent",
        "03" => "SynReceived",
        "04" => "FinWait1",
        "05" => "FinWait2",
        "06" => "TimeWait",
        "07" => "Closed",
        "08" => "CloseWait",
        "09" => "LastAck",
        "0A" => "Listen",
        "0B" => "Closing",
        _ => "",
    }
}

/// A whole /proc/net table; the header and lines it cannot read are skipped.
pub fn parse_table(text: &str, v6: bool, tcp: bool) -> Vec<Entry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            Some(Entry {
                local: parse_addr(f[1], v6)?,
                remote: parse_addr(f[2], v6)?,
                state: if tcp {
                    tcp_state(f[3]).to_string()
                } else {
                    String::new()
                },
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

/// "socket:[12345]", as `readlink /proc/<pid>/fd/<n>` gives it.
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The flows of one moment, with the name of each pid that owns one.
pub fn block(tables: &[(Proto, bool, Vec<Entry>)], owners: &HashMap<u64, (i32, String)>) -> Block {
    let mut b = Block::default();
    for (proto, v6, entries) in tables {
        for e in entries {
            // Inode 0 is a socket no process here holds (TIME_WAIT, or another namespace's); any
            // other not found is held by a process this user may not look into.
            let (pid, name) = owners.get(&e.inode).cloned().unwrap_or_else(|| {
                let who = if e.inode == 0 {
                    "(no process found)"
                } else {
                    "(another user's)"
                };
                (0, who.to_string())
            });
            b.names.insert(pid, name);
            b.flows.push(Flow {
                key: Key {
                    pid,
                    proto: *proto,
                    v6: *v6,
                    local: e.local,
                    remote: e.remote,
                },
                iface: String::new(),
                state: e.state.clone(),
                bytes_in: 0,
                bytes_out: 0,
            });
        }
    }
    b
}

/// Every socket now. `secs` is kept for the caller's rhythm; there is nothing to measure over.
#[cfg(target_os = "linux")]
pub fn measure(secs: u64) -> Option<Sample> {
    let read = |f: &str| std::fs::read_to_string(format!("/proc/net/{f}")).unwrap_or_default();
    let tables = vec![
        (Proto::Tcp, false, parse_table(&read("tcp"), false, true)),
        (Proto::Tcp, true, parse_table(&read("tcp6"), true, true)),
        (Proto::Udp, false, parse_table(&read("udp"), false, false)),
        (Proto::Udp, true, parse_table(&read("udp6"), true, false)),
    ];
    if tables.iter().all(|(_, _, e)| e.is_empty())
        && !std::path::Path::new("/proc/net/tcp").exists()
    {
        return None;
    }
    let mut owners = HashMap::new();
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let name = std::fs::read_to_string(entry.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        for fd in fds.flatten() {
            if let Some(inode) = std::fs::read_link(fd.path())
                .ok()
                .and_then(|l| socket_inode(&l.to_string_lossy()))
            {
                owners.insert(inode, (pid, name.clone()));
            }
        }
    }
    let b = block(&tables, &owners);
    Some(diff(&b, b.clone(), secs.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_read_as_the_kernel_writes_them() {
        assert_eq!(
            parse_addr("0100007F:1F90", false).unwrap().text(),
            "127.0.0.1:8080"
        );
        assert_eq!(parse_addr("00000000:0BB8", false).unwrap().text(), "*:3000");
        assert_eq!(parse_addr("00000000:0000", false).unwrap().text(), "*:*");
        // 198.51.100.7:443
        assert_eq!(
            parse_addr("076433C6:01BB", false).unwrap().text(),
            "198.51.100.7:443"
        );
        // 2001:db8::1 port 443, each word little-endian.
        assert_eq!(
            parse_addr("B80D0120000000000000000001000000:01BB", true)
                .unwrap()
                .text(),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            parse_addr("00000000000000000000000000000000:0016", true)
                .unwrap()
                .text(),
            "*:22"
        );
        assert_eq!(parse_addr("nonsense", false), None);
        assert_eq!(parse_addr("0100007F:1F90", true), None);
    }

    #[test]
    fn a_table_becomes_flows_with_their_owners() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000 100 0 0 10 0\n\
           1: 0100007F:A1B2 076433C6:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 4343 1 0000000000000000 20 4 30 10 -1\n\
           2: broken\n";
        let entries = parse_table(tcp, false, true);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].state, "Listen");
        assert_eq!(entries[1].remote.text(), "198.51.100.7:443");
        assert_eq!(entries[1].inode, 4343);
        let udp = "header\n 5: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   100        0 99 2 0000000000000000 0\n";
        assert_eq!(parse_table(udp, false, false)[0].state, "");
        let owners = HashMap::from([(4242, (31, "devserver".to_string()))]);
        let b = block(&[(Proto::Tcp, false, entries)], &owners);
        assert_eq!(b.flows[0].key.pid, 31);
        assert_eq!(b.names[&31], "devserver");
        assert_eq!(b.flows[1].key.pid, 0, "not ours: no pid without root");
        assert_eq!(b.names[&0], "(another user's)");
        assert_eq!(socket_inode("socket:[4242]"), Some(4242));
        assert_eq!(socket_inode("/dev/null"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_machine_shows_a_listener_this_test_opens() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let s = measure(1).unwrap();
        let me = std::process::id() as i32;
        let mine = s
            .flows
            .iter()
            .find(|m| m.flow.key.local.port == Some(port) && m.flow.state == "Listen")
            .expect("our own listener");
        assert_eq!(mine.flow.key.pid, me);
    }
}
