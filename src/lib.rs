//! Relay: every network connection and listening port on a Mac, per process. A library so
//! that the Patina suite can show it as one of its sections; `relay` the program is `run`.

#[cfg(not(target_os = "macos"))]
compile_error!(
    "Relay reads macOS network statistics (nettop, libproc), so it only builds on macOS."
);

mod addr;
/// `relay-cli`: the connections on the command line.
pub mod cli;
mod dns;
mod gui;
mod history;
mod identity;
pub mod menu;
/// The Patina suite's module protocol, the same file in Patina and in every module.
pub mod module;
mod nettop;
mod sampler;
mod sys;
mod table;
mod whois;

pub use gui::{App, Link, run, serve_module};
pub use menu::{Menu, MenuItem};
