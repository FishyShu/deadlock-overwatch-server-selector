//! Linux stand-in for the "now connected" monitor: same API, never sees a match.
//! shortcut: no packet capture on Linux yet (needs raw-socket privilege), so the in-match guard
//! never triggers; port monitor.rs with an AF_PACKET socket + /proc/net/udp when it is wanted.
use crate::cidr::Cidr;
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct Target {
    pub cidr: Cidr,
    pub game: String,
    pub region: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conn {
    pub game: String,
    pub region: String,
    pub remote: Ipv4Addr,
    pub pps: u32,
}

pub struct Monitor;

impl Monitor {
    pub fn start(_targets: Vec<Target>, _on_change: impl Fn() + Send + 'static) -> Monitor {
        Monitor
    }
    pub fn set_targets(&self, _targets: Vec<Target>) {}
    pub fn current(&self) -> Option<Conn> {
        None
    }
    pub fn running_games(&self) -> Vec<String> {
        Vec::new()
    }
    pub fn error(&self) -> Option<String> {
        Some("not available on Linux yet".into())
    }
}
