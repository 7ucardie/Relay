# Relay

Every network connection and listening port on your Mac, per process, with host names: Rust (edition
2024), egui/eframe, the same stack and packaging as [Redline](https://github.com/7ucardie/Redline) and
[RustDU](https://github.com/7ucardie/RustDU). The window is macOS only; the core and `relay-cli` also build
on Linux, reading /proc (src/procnet.rs, src/sys_linux.rs). The window's crates are macOS-only
dependencies, and the modules only the window uses are behind `#[cfg(target_os = "macos")]` in
src/lib.rs. CI runs the three checks on Linux too; a Linux parser (`procnet::parse_addr`,
`parse_table`, `tcp_state`, `socket_inode`, `block`) gets a fixture test with documentation
addresses, and a test reads this machine's own listener.

## Checks

Run all three before saying a change works, and quote their result:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The tests run Apple's `nettop` and read this machine's real connections (a listener and a connection the
test itself opens on 127.0.0.1), so they only run on macOS. No test runs `whois` or asks a DNS server:
the only lookup is of loopback, which /etc/hosts answers. Keep parsing and classification in plain
functions with a fixture test: `nettop::parse`, `parse_block`, `parse_process`, `parse_flow`,
`parse_endpoint`, `diff`, `addr::classify`, `resolvable`, `port_name`, `whois::extract`,
`parse_codesign`, `Tracker::update`, `build_rows`, `build_hosts`, `sentence`, `fit_columns`,
`item_actions`, and for `relay-cli` `cli::parse`, `select`, `text`, `json`. Fixtures use documentation addresses (192.0.2.x, 198.51.100.x, 2001:db8::), never real
ones. tests/module.rs runs the binary as a module: hello, a first frame, an off-screen frame, a jump to
a pid, Quit, and quitting when stdin closes.

## Rules

- Code by [ponytail](https://github.com/DietrichGebert/ponytail): the smallest change that fully solves the task.
  In this order: leave it out, reuse what is here, std or macOS itself, a crate already in Cargo.toml, and only
  then new code. No new dependency for a few lines, no option or abstraction nobody asked for; deleting beats
  adding. Never cut checks on input from outside, errors that would lose data, security, accessibility or tests.
- Relay only reads; it has no call that acts on a process or connection. macOS lets an app block or
  close a connection only through a Network Extension with an entitlement from Apple.
- The window never waits on the kernel, the network or a subprocess: `nettop` and libproc run on the
  sampler thread, `getnameinfo` on the resolver's workers, `codesign` and `whois` on their own threads.
- Nothing about an address leaves the Mac unless the user allows it: reverse DNS only while Resolve
  names is on (it asks the configured DNS server, once per address, never for loopback, wildcard,
  multicast or link-local addresses), `whois` only when the user chooses Who Owns This Address?.
- `relay-cli` (src/cli.rs) is the view on the command line, and `cli::output` the same for Patina's AI
  mode. Reverse DNS only with `--names` (the same rules as Resolve names), never `whois`, and
  `--no-addresses` leaves out every address and host name.
- Of a process Relay reads the name and the executable path, nothing else: never its arguments or
  environment, which often hold secrets.
- No screenshot in the repository, and no real address or host name in a fixture: both would show
  somebody's connections.
- Relay is a library with a thin binary. `App::embedded`, `logic`, `ui`, `show_search`, `show_pid` and
  `take_links`, `menus` and `menu_action` are what the Patina suite builds against: change them
  together with [Patina](https://github.com/7ucardie/Patina). src/menu.rs is the suite's menu
  contract, the same file as in Redline. Embedded, a link goes to the host as a `Link`; standalone it
  launches the other app.
- The right-click menu of a row and the item menu in the menu bar (Connection) are built from the same
  list, `item_actions`: same ids, labels, order, separators and disabled items. The inspector's buttons
  come from it too. Add an action there, never to one of them alone.
- src/module.rs is the Patina suite's module protocol (revision 2), copied verbatim from Patina's
  `main`: never edit it here; change it in Patina and copy it into every module, and `cmp` it against
  Patina's. `relay --patina-module` serves `App` through it (`serve_module` in src/gui.rs); served,
  Relay takes its look from Patina and never sets visuals, and `Link::Process` goes out as the module
  `Link::Process`, `ContainProcess` and `ContainAddress` as theirs. Contain… is in `item_actions` only
  where those links arrive: embedded and `module::revision(ctx).is_none_or(|r| r >= 2)`. It is a link,
  never an action: Contain acts only after asking in its own dialog.
- src/suite.rs is the Patina suite as an app on its own shows it, the same file in every app: change
  it in all of them at once. Its window and entry are only in the standalone window, never embedded.
- Comment only the why. Update README.md when a column, view, filter, action or script changes.
