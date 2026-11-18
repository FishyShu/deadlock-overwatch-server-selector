//! No tray on Linux yet: `Tray::new` fails, so the GUI runs without one and closes normally.
//! shortcut: tray-icon needs a GTK main loop that winit doesn't run; add one (or ksni) if the tray is wanted.
use eframe::egui;

#[derive(Debug, Clone, PartialEq)]
pub enum TrayCmd {
    Show,
    AllowAll,
    Preset(String),
    Quit,
}

pub struct Tray;

impl Tray {
    pub fn new(_ctx: &egui::Context, _presets: &[String]) -> Result<Tray, String> {
        Err("no tray on Linux".into())
    }
    pub fn set_presets(&mut self, _presets: &[String]) {}
    pub fn poll(&self) -> Vec<TrayCmd> {
        Vec::new()
    }
    pub fn set_tooltip(&self, _text: &str) {}
}

pub fn handle_close_to_tray(_ctx: &egui::Context) -> bool {
    false
}
