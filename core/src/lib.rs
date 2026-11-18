pub mod cidr;
#[cfg(windows)]
pub mod firewall;
#[cfg(not(windows))]
#[path = "firewall_linux.rs"]
pub mod firewall;
pub mod games;
#[cfg(windows)]
pub mod monitor;
#[cfg(not(windows))]
#[path = "monitor_linux.rs"]
pub mod monitor;
#[cfg(windows)]
pub mod ping;
#[cfg(not(windows))]
#[path = "ping_linux.rs"]
pub mod ping;
pub mod presets;
pub mod profile;
pub mod refresh;
pub mod sdr;
pub mod toggle;
#[cfg(windows)]
pub use windows::core::Error as FwError;
#[cfg(not(windows))]
pub use firewall::FwError;
