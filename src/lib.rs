//! Relay: every network connection and listening port on a Mac, per process. A library so
//! that the Patina suite can show it as one of its sections; `relay` the program is `run`. On
//! Linux only the core and `relay-cli` build, reading /proc instead of nettop and libproc.

// The window's half of the core (the resolver pool, bundle descriptions) has no user on Linux yet.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

mod addr;
/// `relay-cli`: the connections on the command line.
pub mod cli;
mod dns;
#[cfg(target_os = "macos")]
mod gui;
#[cfg(target_os = "macos")]
mod history;
mod identity;
#[cfg(target_os = "macos")]
pub mod menu;
/// The Patina suite's module protocol, the same file in Patina and in every module.
#[cfg(target_os = "macos")]
pub mod module;
mod nettop;
/// The rest of the Patina suite, as the window on its own shows it; the same file in every app.
#[cfg(target_os = "macos")]
pub mod suite;
// The Linux parsers build and are tested on macOS too; only Linux calls them.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod procnet;
mod sampler;
#[cfg(target_os = "macos")]
mod sys;
#[cfg(target_os = "linux")]
#[path = "sys_linux.rs"]
mod sys;
#[cfg(target_os = "macos")]
mod table;
#[cfg(target_os = "macos")]
mod whois;

#[cfg(target_os = "macos")]
pub use gui::{App, Link, run, serve_module};
#[cfg(target_os = "macos")]
pub use menu::{Menu, MenuItem};
