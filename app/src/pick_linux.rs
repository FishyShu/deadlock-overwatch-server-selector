//! "Open file" dialog for locating a game exe, via KDE's kdialog (zenity as a fallback).
use std::path::PathBuf;
use std::process::Command;

/// Blocks until the user picks a file or cancels (None).
pub fn exe(title: &str) -> Option<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_default();
    let out = Command::new("kdialog").args(["--title", title, "--getopenfilename", &home, "*.exe"]).output()
        .or_else(|_| Command::new("zenity").args(["--file-selection", "--title", title, "--file-filter=*.exe"]).output())
        .ok()?;
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !p.is_empty()).then(|| PathBuf::from(p))
}
