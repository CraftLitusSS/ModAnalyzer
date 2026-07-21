use crate::api;
use crate::jvm;
use crate::scanner;
use eframe::egui;
use egui::{Color32, RichText};
use egui_extras::{Column, TableBuilder};
use rfd::FileDialog;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

#[derive(Clone, Debug, PartialEq)]
pub enum ModStatus {
    Verified,
    Unknown,
    Suspicious,
    Replace(String),
}

#[derive(Clone, Debug)]
pub struct ScanResultItem {
    pub file_name: String,
    pub path: String,
    pub status: ModStatus,
    pub details: Vec<String>,
}

pub enum ScanMessage {
    Progress { current: usize, total: usize, file_name: String },
    JvmResult(Vec<String>),
    ItemScanned(ScanResultItem),
    Done,
}

pub struct LitusApp {
    target_dir: String,
    is_scanning: bool,
    scan_progress: (usize, usize, String),
    scan_results: Vec<ScanResultItem>,
    jvm_issues: Vec<String>,
    receiver: Option<mpsc::Receiver<ScanMessage>>,

    // Filters
    show_verified: bool,
    show_unknown: bool,
    show_flagged: bool,

    // Modal popup
    selected_item: Option<ScanResultItem>,
}

impl Default for LitusApp {
    fn default() -> Self {
        let profile = std::env::var("USERPROFILE").unwrap_or_else(|_| String::from("."));
        let default_dir = format!("{}\\AppData\\Roaming\\.minecraft\\mods", profile);
        
        Self {
            target_dir: default_dir,
            is_scanning: false,
            scan_progress: (0, 0, String::new()),
            scan_results: Vec::new(),
            jvm_issues: Vec::new(),
            receiver: None,
            show_verified: true,
            show_unknown: true,
            show_flagged: true,
            selected_item: None,
        }
    }
}

impl LitusApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        // Here we can configure fonts if needed, for now default is fine
        Self::default()
    }

    fn start_scan(&mut self) {
        let path = self.target_dir.clone();
        if path.is_empty() || !Path::new(&path).exists() {
            return; // Invalid path
        }
        
        self.is_scanning = true;
        self.scan_results.clear();
        self.jvm_issues.clear();
        self.scan_progress = (0, 0, String::new());
        
        let (tx, rx) = mpsc::channel();
        self.receiver = Some(rx);

        thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let Ok(entries) = fs::read_dir(&path) else {
                    let _ = tx.send(ScanMessage::Done);
                    return;
                };

                let mut jar_files = Vec::new();
                for entry in entries.flatten() {
                    if let Ok(file_type) = entry.file_type() {
                        if file_type.is_file() {
                            let name = entry.file_name().to_string_lossy().to_string();
                            if name.ends_with(".jar") {
                                jar_files.push(entry);
                            }
                        }
                    }
                }

                let total_files = jar_files.len();
                
                for (idx, jar) in jar_files.iter().enumerate() {
                    let name = jar.file_name().to_string_lossy().to_string();
                    let file_path = jar.path().to_string_lossy().to_string();
                    
                    let _ = tx.send(ScanMessage::Progress { 
                        current: idx + 1, 
                        total: total_files, 
                        file_name: name.clone() 
                    });

                    // 1. Hash Check
                    let mut is_verified = false;
                    let mut is_whitelisted = false;
                    if let Some(hash) = crate::get_file_sha1(&file_path) {
                        if let Some(info) = api::query_modrinth(&hash).await {
                            is_verified = true;
                            is_whitelisted = info.is_modrinth_whitelisted;
                        } else if let Some(_info) = api::query_megabase(&hash).await {
                            is_verified = true;
                        }
                    }

                    if let Some(timestamp) = scanner::check_usn_replace(&file_path) {
                        let _ = tx.send(ScanMessage::ItemScanned(ScanResultItem {
                            file_name: name,
                            path: file_path,
                            status: ModStatus::Replace(timestamp),
                            details: vec!["Self-Destruct izi bulundu (USN Journal Data Truncation / ID Change)".to_string()],
                        }));
                        continue;
                    }

                    if is_whitelisted {
                        let _ = tx.send(ScanMessage::ItemScanned(ScanResultItem {
                            file_name: name,
                            path: file_path,
                            status: ModStatus::Verified,
                            details: vec!["Doğrulandı (Modrinth)".to_string()],
                        }));
                        continue;
                    }

                    // 2. Mod Scan (Suspicious)
                    let mut is_suspicious = false;
                    let mut details = Vec::new();
                    let res = scanner::invoke_mod_scan(&file_path);
                    if !res.patterns.is_empty() || !res.strings.is_empty() || !res.fullwidth.is_empty() {
                        is_suspicious = true;
                        details.extend(res.patterns.into_iter());
                        details.extend(res.strings.into_iter());
                        details.extend(res.fullwidth.into_iter());
                    }

                    // 3. Bypass Scan
                    let mut is_bypass = false;
                    let flags = scanner::invoke_bypass_scan(&file_path);
                    if !flags.is_empty() {
                        is_bypass = true;
                        let mut bypass_details = flags.clone();
                        bypass_details.extend(details);
                        details = bypass_details;
                    }

                    // 4. Obfuscation Scan
                    let mut is_obfuscated = false;
                    let obf_flags = scanner::invoke_obfuscation_scan(&file_path);
                    if !obf_flags.is_empty() && !is_suspicious && !is_bypass {
                        is_obfuscated = true;
                        details.extend(obf_flags);
                    }

                    let status = if is_bypass || is_suspicious || is_obfuscated {
                        ModStatus::Suspicious
                    } else if is_verified {
                        details.push("Doğrulandı (Megabase)".to_string());
                        ModStatus::Verified
                    } else {
                        details.push("Bilinmeyen Kaynak".to_string());
                        ModStatus::Unknown
                    };

                    let _ = tx.send(ScanMessage::ItemScanned(ScanResultItem {
                        file_name: name,
                        path: file_path,
                        status,
                        details,
                    }));
                }

                // JVM Scan
                let jvm_flags = jvm::scan_jvm();
                let _ = tx.send(ScanMessage::JvmResult(jvm_flags));
                
                let _ = tx.send(ScanMessage::Done);
            });
        });
    }

    fn draw_table(&mut self, ui: &mut egui::Ui) {
        let mut filtered_results: Vec<&ScanResultItem> = self.scan_results.iter().filter(|r| {
            match r.status {
                ModStatus::Verified => self.show_verified,
                ModStatus::Unknown => self.show_unknown,
                ModStatus::Suspicious | ModStatus::Replace(_) => self.show_flagged,
            }
        }).collect();

        // Sort by severity: Suspicious, Unknown, Verified
        filtered_results.sort_by_key(|r| match r.status {
            ModStatus::Replace(_) => 0,
            ModStatus::Suspicious => 1,
            ModStatus::Unknown => 2,
            ModStatus::Verified => 3,
        });

        TableBuilder::new(ui)
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(300.0).resizable(true)) // File Name
            .column(Column::initial(100.0).resizable(true)) // Status
            .column(Column::remainder()) // Path
            .header(30.0, |mut header| {
                header.col(|ui| { ui.strong("Mod İsmi"); });
                header.col(|ui| { ui.strong("Durum"); });
                header.col(|ui| { ui.strong("Dosya Yolu"); });
            })
            .body(|mut body| {
                for item in filtered_results {
                    let row_height = 30.0;
                    body.row(row_height, |mut row| {
                        row.col(|ui| {
                            let label = ui.selectable_label(self.selected_item.as_ref().map_or(false, |s| s.path == item.path), &item.file_name);
                            if label.clicked() {
                                self.selected_item = Some(item.clone());
                            }
                        });
                        row.col(|ui| {
                            let (text, color) = match &item.status {
                                ModStatus::Verified => ("Doğrulandı", Color32::GREEN),
                                ModStatus::Unknown => ("Bilinmeyen", Color32::YELLOW),
                                ModStatus::Suspicious => ("Şüpheli", Color32::RED),
                                ModStatus::Replace(_) => ("Replace", Color32::from_rgb(255, 100, 100)),
                            };
                            if ui.add(egui::Button::new(RichText::new(text).color(color).strong())).clicked() {
                                self.selected_item = Some(item.clone());
                            }
                        });
                        row.col(|ui| {
                            ui.label(&item.path);
                        });
                    });
                }
            });
    }
}

impl eframe::App for LitusApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Purple Theme
        let mut visuals = egui::Visuals::dark();
        visuals.window_rounding = 8.0.into();
        // Deep purple accent
        visuals.selection.bg_fill = Color32::from_rgb(138, 43, 226); 
        ctx.set_visuals(visuals);

        let mut done = false;
        if let Some(rx) = &self.receiver {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ScanMessage::Progress { current, total, file_name } => {
                        self.scan_progress = (current, total, file_name);
                    },
                    ScanMessage::ItemScanned(item) => {
                        self.scan_results.push(item);
                    },
                    ScanMessage::JvmResult(flags) => {
                        self.jvm_issues = flags;
                    },
                    ScanMessage::Done => {
                        self.is_scanning = false;
                        done = true;
                    }
                }
            }
            // Request repaint so the UI updates while scanning
            ctx.request_repaint();
        }
        if done {
            self.receiver = None;
        }

        egui::TopBottomPanel::top("top_panel").show(ctx, |ui| {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("Litus Mod Analyzer").color(Color32::from_rgb(216, 191, 216))); // Thistle purple
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label("Yapımcı: itzveloii");
                });
            });
            ui.add_space(10.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            // Controls
            ui.horizontal(|ui| {
                ui.label("Mod Klasörü:");
                ui.text_edit_singleline(&mut self.target_dir);
                if ui.button("Klasör Seç").clicked() {
                    if let Some(path) = FileDialog::new().pick_folder() {
                        self.target_dir = path.to_string_lossy().to_string();
                    }
                }

                ui.add_space(20.0);

                if self.is_scanning {
                    ui.add(egui::Spinner::new());
                    let (curr, total, name) = &self.scan_progress;
                    ui.label(format!("Taranıyor: {}/{} - {}", curr, total, name));
                } else {
                    if ui.button("Tara").clicked() {
                        self.start_scan();
                    }
                }
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(10.0);

            // Filters
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.show_verified, "Sadece Doğrulanmış");
                ui.checkbox(&mut self.show_unknown, "Bilinmeyenler");
                ui.checkbox(&mut self.show_flagged, "Şüpheli/İşaretli");
            });

            ui.add_space(10.0);
            
            // JVM Flags
            if !self.jvm_issues.is_empty() {
                ui.group(|ui| {
                    ui.heading(RichText::new(format!("JVM Sorunları ({})", self.jvm_issues.len())).color(Color32::YELLOW));
                    for issue in &self.jvm_issues {
                        ui.label(RichText::new(issue).color(Color32::RED));
                    }
                });
                ui.add_space(10.0);
            } else if !self.is_scanning && !self.scan_results.is_empty() {
                ui.group(|ui| {
                    ui.label(RichText::new("JVM'de birşey bulunamadı.").color(Color32::LIGHT_GRAY));
                });
                ui.add_space(10.0);
            }

            // Table
            self.draw_table(ui);
        });

        // Popup Modal
        if let Some(item) = self.selected_item.clone() {
            let mut open = true;
            egui::Window::new("Mod Detayları")
                .open(&mut open)
                .collapsible(false)
                .resizable(true)
                .default_width(400.0)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.heading(&item.file_name);
                        ui.separator();
                        ui.label(format!("Yol:\n{}", item.path));
                        ui.add_space(10.0);
                        if let ModStatus::Replace(ref timestamp) = item.status {
                            ui.label(RichText::new(format!("Replace İşlemi Gerçekleşti\nDeğiştirilme Saati: {}", timestamp)).color(Color32::from_rgb(255, 100, 100)).strong());
                            ui.add_space(10.0);
                        }
                        ui.label("Tespit Edilenler:");
                        if item.details.is_empty() {
                            ui.label("-");
                        } else {
                            for detail in &item.details {
                                let color = match &item.status {
                                    ModStatus::Verified | ModStatus::Unknown => Color32::LIGHT_GRAY,
                                    ModStatus::Suspicious | ModStatus::Replace(_) => Color32::RED,
                                };
                                ui.label(RichText::new(detail).color(color));
                            }
                        }
                        ui.add_space(15.0);
                        if ui.button("Kapat").clicked() {
                            self.selected_item = None;
                        }
                    });
                });
            if !open {
                self.selected_item = None;
            }
        }
    }
}
