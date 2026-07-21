#![windows_subsystem = "windows"]
mod api;
mod gui;
mod jvm;
mod rules;
mod scanner;

use eframe::egui;
use sha1::{Digest, Sha1};
use std::fs;

pub fn get_file_sha1(path: &str) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha1::new();
    let mut buffer = [0; 8192];
    use std::io::Read;
    loop {
        let count = file.read(&mut buffer).ok()?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let result = hasher.finalize();
    Some(hex::encode(result))
}

fn load_icon() -> egui::IconData {
    let image = image::load_from_memory(include_bytes!("icon.jpg"))
        .expect("Failed to load icon")
        .into_rgba8();
    let (width, height) = image.dimensions();
    let rgba = image.into_raw();
    egui::IconData {
        rgba,
        width,
        height,
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 600.0])
            .with_min_inner_size([600.0, 400.0])
            .with_title("Litus Mod Analyzer")
            .with_icon(std::sync::Arc::new(load_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "Litus Mod Analyzer",
        options,
        Box::new(|cc| Ok(Box::new(gui::LitusApp::new(cc)))),
    )
}
