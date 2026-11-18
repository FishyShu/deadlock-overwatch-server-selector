//! Shared GUI pieces for the svtoggle binaries.

pub mod map;
#[cfg(windows)]
pub mod tray;
#[cfg(not(windows))]
#[path = "tray_linux.rs"]
pub mod tray;
#[cfg(windows)]
pub mod single;
#[cfg(not(windows))]
#[path = "single_linux.rs"]
pub mod single;
pub mod icon;
pub mod theme;
#[cfg(windows)]
pub mod pick;
#[cfg(not(windows))]
#[path = "pick_linux.rs"]
pub mod pick;
