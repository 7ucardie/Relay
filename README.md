<p align="center"><img src="assets/relay.png" width="160" alt="Relay logo"></p>

<h1 align="center">Relay</h1>

<p align="center">
  <a href="https://github.com/7ucardie/Relay/actions/workflows/ci.yml">
    <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/7ucardie/Relay/ci.yml?branch=main&label=CI&style=for-the-badge">
  </a>
  <a href="LICENSE">
    <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-009688.svg?style=for-the-badge">
  </a>
  <a href="https://github.com/7ucardie/Relay/issues">
    <img alt="GitHub Issues" src="https://img.shields.io/github/issues/7ucardie/Relay?color=F44336&style=for-the-badge">
  </a>
  <a href="https://github.com/7ucardie/Relay/stargazers">
    <img alt="GitHub Stars" src="https://img.shields.io/github/stars/7ucardie/Relay?color=FFEB3B&style=for-the-badge">
  </a>
  <a href="https://github.com/7ucardie/Relay/network">
    <img alt="GitHub Forks" src="https://img.shields.io/github/forks/7ucardie/Relay?color=2196F3&style=for-the-badge">
  </a>
</p>
<p align="center">
  <img alt="Rust edition 2024" src="https://img.shields.io/badge/Rust-edition%202024-DEA584.svg?logo=rust&logoColor=white&style=for-the-badge">
  <img alt="egui 0.38" src="https://img.shields.io/badge/egui-0.38-FF5722.svg?style=for-the-badge">
  <img alt="macOS arm64 and x64" src="https://img.shields.io/badge/macOS-arm64%20%7C%20x64-000000.svg?logo=apple&logoColor=white&style=for-the-badge">
</p>

See every network connection and listening port on your Mac, per process, with host names instead of
addresses. A table of who talks to whom and how much, and an inspector that says in plain words what the
selected connection is. The idea of Sysinternals TCPView, for macOS. Rust and egui.

## Install

On a Mac, the app needs macOS 26 or newer.

Download `relay-<version>-darwin-arm64.tar.gz` (Apple silicon) or `-darwin-amd64.tar.gz` (Intel) from
the [latest release](https://github.com/7ucardie/Relay/releases/latest), unpack it and move `Relay.app`
to Applications. `SHA256SUMS` in the release lists the checksum of each file. The app is signed with a Developer ID and notarized by Apple, so macOS opens it
without asking.

Or [build it yourself](#build-and-run). A tag `vX.Y.Z` that matches the version in Cargo.toml makes a
release: the Release workflow builds both archives and publishes them.

## What it shows

**Connections**: every socket that has another end, of every process of every user, renewed every 1, 2
or 5 seconds. No root needed. Pause freezes the table so you can read it.

| Column | Meaning |
| --- | --- |
| Process | Name and pid, with the full name and the executable's path on hover |
| Protocol | TCP, UDP or QUIC, and 4 or 6 for the IP version. QUIC only when macOS reports it as such: an app that brings its own QUIC, such as Chrome, shows as UDP |
| Local | Address and port on this Mac |
| Remote | Host name, or the address until the name is known (and on hover), then the port and what that port is usually for: `:443 https` |
| State | TCP: Established, CloseWait and so on, as nettop names it. UDP has no state: Open has one other end. Closed once it is gone |
| Interface | `en0`, `lo0`, `utun3` … |
| In /s, Out /s | Bytes per second over the last interval |
| Total in, Total out | Bytes since the connection began |
| Age | How long Relay has seen it; `3 min+` when it was already open when Relay started watching |

Click a column to sort by it. To start with, the busiest is on top: by rate, then by total bytes.

The columns fit the window: names and addresses that do not fit end in … and show in full on hover.
When the window is too narrow for every column, Interface goes first, then Protocol, then Local (in By
remote host: Network); the inspector still shows them. Drag the edge of a column to widen it; the widths
are fitted again when the window or the inspector changes size.

**Group by process** (on to start with): each process is a row with its connections under it, their
number and the sum of their rates and totals. Fold it with the arrow or a double-click and the one row
stands for all of them. Switched off, the table is a flat list.

**Listening ports**: the sockets that have no other end. A TCP socket in state Listening waits for
connections; a UDP socket is Bound: it takes whatever is sent to its port. The Local column says whether
it listens on every address (`*:8080`) or only on one, such as `127.0.0.1:8080`, which only this Mac can
reach.

**By remote host**: all connections added up per host at the other end: host, address, whether it is
public, private or loopback, the number of processes and connections, rates and totals. Addresses that
share a name are one row.

**Show**: each kind of row has a toggle, kept until you quit.

| Toggle | Lists | To start with |
| --- | --- | --- |
| Loopback | Connections of this Mac with itself (127.0.0.1, ::1) | hidden |
| Local network | Connections to private addresses (RFC 1918, link-local, unique local, 100.64/10) and multicast | shown |
| Idle | Connections that have not carried a single byte | hidden |
| Apple processes | Processes that run from the system's own folders: part of macOS | shown |
| Closed | Connections that ended in the last 30 seconds, greyed out | shown |

**Show all** hides nothing; **Reset filters** goes back to the table above. Loopback, Local network and
Idle say something about the other end, so they do not apply to Listening ports.

**Search** (⌘F): process, pid, host name, address, port, port name (`https`, `ssh`, `mdns`), protocol,
state or interface. Every word must match. Search results are a flat list.

**Total** (top right): bytes per second down and up over every connection, with its recent history.

**Inspector** (right) for the selected row:

| Row | Shows |
| --- | --- |
| A connection | What it is in a sentence: "Google Chrome has an established TCP connection to example.com (198.51.100.7) on port 443 (https) over en0.", or for one that came in, "from 198.51.100.7 to port 22 (ssh) of this Mac". Rates with their history, totals, how long it has been seen. The remote end: host name, address, port, and what kind of address it is. The local end and interface. The process: what it is, its path, and who signed it: Apple, the App Store, a named developer, ad hoc or nobody |
| A process | How many connections it has to how many addresses and what it listens on, each a link to that connection; rates and totals; the process as above |
| A remote host | Its addresses, its connections per process, rates and totals |

**Actions**, in the inspector, on right-click and in the Connection menu: Copy Address, Copy Host Name,
Copy as `host:port`; Who Owns This Address? (see below); Inspect in Redline, Reveal Process in Finder;
Contain…. With [Redline](https://github.com/7ucardie/Redline) in /Applications or ~/Applications, Inspect
in Redline opens it on the process that owns the connection. Contain…: in Patina, sends the process and
the address at the other end to Contain, which asks before it acts; the address only when there is one
to block (not for a listening socket, loopback or no address). Not shown on its own, nor in a Patina too
old for it. Relay itself still only reads.

**Menus** are in the macOS menu bar: View (the three views, group by process, the Show toggles, Show All,
Reset Filters, Resolve Names, Pause, update interval, Find) and Connection (the actions above, for the
selected row). Right-click a row (a connection, a listening port, a process or a host) to select it and
get the same menu next to it: the same actions in the same order, greyed out where they do not apply.

Click selects, ↑ and ↓ move the selection, double-click folds and unfolds a process, Esc clears the search
and then the selection. `relay 1234` starts with only the connections of that pid (it shows as a chip next
to the search field; click it to list everything again), `relay github` with that search.

### What leaves your Mac

- **Resolve names** (on to start with) turns addresses into host names by reverse DNS. Each lookup asks
  the DNS server your Mac is configured to use which name belongs to that address, once per address; the
  answer is kept until you quit. So that server learns which addresses Relay showed you. Loopback is
  shown as `localhost` without asking; wildcard, multicast and link-local addresses are never looked up.
  Switch Resolve names off and Relay asks nothing and shows addresses only.
- **Who Owns This Address?** in the inspector, the right-click menu or the Connection menu runs `/usr/bin/whois` for that one public address and shows
  the organisation, network name, description, range and country lines of the answer. It sends the address to the
  WHOIS servers of the internet registries. Nothing is sent unless you choose it.

Nothing else is sent anywhere.

### What Relay cannot do

Relay only reads. It cannot block or close a connection: macOS allows that only to a Network Extension,
which needs an entitlement from Apple.

The numbers come from Apple's `nettop`, the front end to what Activity Monitor uses; macOS has no public
API for them. Each measurement is one run of it, so the list is as fresh as the interval: a connection
that opens and closes within one interval may never be seen. A socket's age is counted from when Relay
first saw it: macOS does not say when it was opened. The port names are what a port is usually used for;
nothing looks at the traffic. Reverse DNS gives the name the owner of an address published for it, which
for a big service is often a server's name, not the site you visited.

Of a process Relay reads the name and the path of the executable, never its arguments or environment.

**In the Patina suite**: Relay is also a library, and a section of
[Patina](https://github.com/7ucardie/Patina). There, Inspect in Redline opens the process in the Redline
section, and Relay stops measuring while its section is off screen.

**As a Patina module**: `relay --patina-module` runs Relay without a window of its own, for Patina to
show inside its window. Patina sends it the mouse, the keyboard and its theme over stdin; Relay answers
with what it drew, its menus (View, Connection) and its links over stdout (the protocol is src/module.rs,
revision 2, the same file in Patina and every module). nettop, the name lookups and whois run in that process, and it
stops measuring while its section is off screen. A jump from another app shows a pid's connections or a
search; Inspect in Redline goes to Patina, which opens Redline on the process. It quits when Patina tells
it to or goes away. Patina runs a build of your own when its settings name it:
`module = /path/to/Relay.app`.

**Flows:** [docs/FLOWS.md](docs/FLOWS.md) walks through the common questions step by step, alone and together with the other apps in Patina.

## Command line

`relay-cli` is the same view without the window: for a terminal, a script, or Patina's AI mode. It measures
over one second, prints a table, or JSON with `--json`, and only reads.

```sh
relay-cli                         # every connection and listening port, the busiest first
relay-cli --names                 # with host names from reverse DNS
relay-cli --listening             # only listening ports
relay-cli --no-addresses --json   # processes, ports and traffic, without any address
relay-cli safari                  # process, path, address or host name contains "safari"
```

| Option | Does |
| --- | --- |
| `--names` | Look up host names (reverse DNS), as Resolve names does: asks the configured DNS server, never for loopback, wildcard, multicast or link-local addresses |
| `--no-addresses` | Leave out every address and host name: process, ports, state and traffic only |
| `--listening` | Only listening ports |
| `--sort KEY` | `total` (default), `in`, `out`, `process`, `pid` or `remote` |
| `-n`, `--top N` | How many rows (default 20, `0` for all) |
| `--json` | JSON instead of a table; rates in bytes per second |

Without `--names` nothing about an address leaves the Mac. It never runs `whois` and cannot block or close a
connection.

### On Linux

`relay-cli` also builds and runs on Linux, for a server you look at with
[Lookout](https://github.com/7ucardie/Lookout) or over ssh. The window stays macOS only. It reads
`/proc/net/tcp`, `tcp6`, `udp` and `udp6`, and finds whose each socket is from the `socket:[inode]`
links in `/proc/<pid>/fd`. Two differences:

- No traffic per connection: Linux keeps no per-socket count an unprivileged program can read, so
  the rates are zero.
- Without root, a socket of another user's process has no pid (`(another user's)`); run it as root to
  see every owner. A socket no process holds any more shows as `(no process found)`.

```sh
cargo install --git https://github.com/7ucardie/Relay --bin relay-cli
```

Each release also has `relay-cli` for Linux, x86-64 and arm64: `relay-cli-<version>-linux-amd64.tar.gz` and `-arm64.tar.gz`, listed in `SHA256SUMS`.

## Build and run

```sh
cargo run --release              # every connection
cargo run --release -- github    # start with a search
cargo run --release -- 1234      # start with the connections of that pid
```

Checks, as CI runs them on macOS:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The tests run `nettop` and look for a connection they open themselves, so they only run on macOS. They
never run `whois` or ask a DNS server. tests/module.rs starts `relay --patina-module` as Patina does. Successful CI runs also store an ad-hoc signed Apple Silicon app
under the workflow run's Artifacts. That build is not notarized.

## Package and sign

`packaging/macos-app.sh` wraps the binary in `Relay.app` with the icon and signs it ad hoc, or with
`SIGN_IDENTITY` set, with your Developer ID and the hardened runtime:

```sh
cargo build --release
sh packaging/macos-app.sh target/release/relay 0.2.0 out
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" sh packaging/macos-app.sh target/release/relay 0.2.0 out
```

## Part of the Patina suite

Relay works on its own, and is one of the apps of the [Patina suite](https://7ucardie.github.io/Patina/):
Redline (processes), RustDU (disk), Hangar (AI coding projects), Ignition (startup items), Spare
(backups), Relay (network), Scout (what stands out), Lookout (other computers and clusters) and
Contain (acting, after asking). [Patina](https://github.com/7ucardie/Patina) runs them in one window,
with one menu bar and links from one app to another. In Relay on its own, the Relay menu › The Patina Suite… lists the
others, opens the ones you have installed and links to the download of the rest; inside Patina it is
not shown. The list is src/suite.rs, the same file in every app.

## Bills of materials

Every CI run stores what the build is made of under its Artifacts (`bom`): an SBOM and a CBOM (the
cryptography the crates and the system programs bring), CycloneDX 1.7, and the SBOM again in 1.6 for
tools that read no newer. They come from Patina's action, `.github/actions/bom`, pinned to a commit;
see [Patina's README](https://github.com/7ucardie/Patina#bills-of-materials). Releases attach them as `relay-<version>.sbom.cdx.json` and so on, listed in `SHA256SUMS`.

## Layout

```
src/main.rs        the program: `relay::run` with an optional pid or search, or a Patina module
src/lib.rs         the library: `App`, `Link`, `run` and `serve_module`, for the Patina suite
src/cli.rs         `relay-cli` (src/bin/relay-cli.rs): options, the table and JSON
src/menu.rs        the menus as data, and the macOS menu bar built from them
src/module.rs      the Patina module protocol, copied verbatim from Patina
src/nettop.rs      runs nettop and parses it: processes, flows, their totals and rates
src/sampler.rs     background thread: one nettop run per interval, and whose each pid is
src/sys.rs         libproc: name and executable path of a pid
src/sys_linux.rs   Linux: the same from /proc
src/procnet.rs     Linux: the sockets from /proc/net and their owners from /proc/<pid>/fd
src/history.rs     connections over time: closed ones kept for 30 s, recent rates per connection
src/addr.rs        what an address is (loopback, private, multicast, public) and port names
src/dns.rs         reverse DNS with getnameinfo on worker threads, and the cache of names
src/whois.rs       runs whois on request and picks the owner out of the answer
src/identity.rs    what a process is: description, app bundle, code signature
src/table.rs       filters, search, sorting, grouping by process and by host, the sentence
src/gui.rs         window: toolbar, the tables fitted to their room, inspector; the module
tests/module.rs    `relay --patina-module` as Patina runs it
assets/            icon
packaging/         macOS .app script
```

A release can also be started from GitHub's Actions tab, on a phone too: Release › Run workflow, with the tag (it must match the version in Cargo.toml). Publishing `patina-relay` to crates.io comes after, by hand, once the release has been tried: Publish › Run workflow publishes the commit of the release whose version is in Cargo.toml, and refuses when that release is not published yet. It needs the repository secret `CARGO_REGISTRY_TOKEN`.

**Where a download comes from.** Every file of a release, `SHA256SUMS` included, has a build attestation from GitHub: proof that this repository's Release workflow made it from the tagged commit. Check one with `gh attestation verify <file> -R 7ucardie/Relay`. It does not replace Apple's signature: the release signs the app with a Developer ID and has Apple notarize it, with the six signing secrets named at the top of .github/workflows/release.yml; a release made without them would be signed ad hoc, and macOS would ask once before opening it.

## From crates.io

Published as `patina-relay` when a release is made:

```sh
cargo install patina-relay
```

It installs `relay` and `relay-cli`; the library is still called `relay` in Rust code.
