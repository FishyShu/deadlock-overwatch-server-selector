//! One svtoggle at a time: an flock in $XDG_RUNTIME_DIR, released by the kernel when the process exits.
//! shortcut: a second launch just exits; it can't bring the first window forward (no IPC yet).
use eframe::egui;

pub fn claim() -> bool {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let Ok(f) = std::fs::File::create(dir.join("svtoggle.lock")) else { return true }; // can't tell = run
    match f.try_lock() {
        Ok(()) => {
            std::mem::forget(f); // the lock must live as long as the process
            true
        }
        Err(std::fs::TryLockError::WouldBlock) => false,
        Err(_) => true,
    }
}

pub fn listen(_ctx: &egui::Context) {}
