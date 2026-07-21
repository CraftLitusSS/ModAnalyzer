use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Cursor};
use zip::ZipArchive;
use regex::Regex;
use crate::rules::{SUSPICIOUS_PATTERNS, CHEAT_STRINGS};

#[derive(Debug)]
pub struct ScanResult {
    pub patterns: HashSet<String>,
    pub strings: HashSet<String>,
    pub fullwidth: HashSet<String>,
}

pub fn invoke_mod_scan(file_path: &str) -> ScanResult {
    let mut patterns = HashSet::new();
    let mut strings = HashSet::new();
    let mut fullwidth = HashSet::new();

    let pattern_str = SUSPICIOUS_PATTERNS.join("|");
    // Simple naive word boundary matching in rust regex.
    let re_pattern = Regex::new(&format!(r"(?i)(?:^|[^a-z])({})(?:[^a-z]|$)", pattern_str)).unwrap();
    let re_fw = Regex::new(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}").unwrap();

    let Ok(file) = File::open(file_path) else {
        return ScanResult { patterns, strings, fullwidth };
    };

    let Ok(mut archive) = ZipArchive::new(file) else {
        return ScanResult { patterns, strings, fullwidth };
    };

    let mut buffers: Vec<(String, Vec<u8>)> = Vec::new();

    for i in 0..archive.len() {
        if let Ok(mut entry) = archive.by_index(i) {
            let name = entry.name().to_string();
            
            for cap in re_pattern.captures_iter(&name) {
                if let Some(m) = cap.get(1) {
                    patterns.insert(m.as_str().to_string());
                }
            }

            if name.ends_with(".class") || name.ends_with(".json") || name.ends_with("MANIFEST.MF") {
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    buffers.push((name, buf));
                }
            } else if name.starts_with("META-INF/jars/") && name.ends_with(".jar") {
                // Nested jar
                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    let cursor = Cursor::new(buf);
                    if let Ok(mut nested_archive) = ZipArchive::new(cursor) {
                        for j in 0..nested_archive.len() {
                            if let Ok(mut n_entry) = nested_archive.by_index(j) {
                                let n_name = n_entry.name().to_string();
                                if n_name.ends_with(".class") || n_name.ends_with(".json") || n_name.ends_with("MANIFEST.MF") {
                                    let mut n_buf = Vec::new();
                                    if n_entry.read_to_end(&mut n_buf).is_ok() {
                                        buffers.push((n_name, n_buf));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for (_, buf) in buffers {
        let ascii = String::from_utf8_lossy(&buf).to_string();
        
        for cap in re_pattern.captures_iter(&ascii) {
            if let Some(m) = cap.get(1) {
                patterns.insert(m.as_str().to_string());
            }
        }

        for &cheat in CHEAT_STRINGS {
            if ascii.contains(cheat) {
                strings.insert(cheat.to_string());
            }
        }

        for cap in re_fw.captures_iter(&ascii) {
            fullwidth.insert(cap[0].to_string());
        }
    }

    ScanResult {
        patterns,
        strings,
        fullwidth,
    }
}

pub fn invoke_obfuscation_scan(file_path: &str) -> Vec<String> {
    let mut flags = Vec::new();
    
    let Ok(file) = File::open(file_path) else { return flags; };
    let Ok(mut archive) = ZipArchive::new(file) else { return flags; };

    let mut total_class = 0;
    let mut numeric_count = 0;
    let mut unicode_count = 0;
    let mut fullwidth_count = 0;
    let mut japanese_count = 0;
    let mut single_letter_count = 0;
    let mut two_letter_count = 0;
    let mut gibberish_count = 0;
    let mut no_vowel_count = 0;
    let mut confusion_count = 0;
    let mut single_char_pkg = 0;
    
    let mut content_sample = String::new();
    let mut sample_size = 0;

    let re_numeric = Regex::new(r"^\d+$").unwrap();
    let re_unicode = Regex::new(r"[^\x00-\x7F]").unwrap();
    let re_fw = Regex::new(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]").unwrap();
    let re_jp = Regex::new(r"[\u3040-\u309F\u30A0-\u30FF]").unwrap();
    let re_s1 = Regex::new(r"^[a-zA-Z]$").unwrap();
    let re_s2 = Regex::new(r"^[a-zA-Z]{2}$").unwrap();
    let re_conf = Regex::new(r"^[Il1O0]+$|^[_]+$").unwrap();
    let re_alpha = Regex::new(r"^[a-zA-Z]+$").unwrap();
    let re_cluster = Regex::new(r"[bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ]{3,}").unwrap();

    let cheat_obfuscators = vec![
        ("Skidfuscator", vec!["dev/skidfuscator", "Skidfuscator", "skidfuscator.dev"]),
        ("Paramorphism", vec!["Paramorphism", "paramorphism-", "dev/paramorphism"]),
        ("Radon", vec!["ItzSomebody/Radon", "me/itzsomebody/radon", "Radon Obfuscator"]),
        ("Zelix", vec!["ZKMFLOW", "ZKM", "ZelixKlassMaster", "com/zelix"]),
        ("Stringer", vec!["StringerJavaObfuscator", "com/licel/stringer"]),
    ];

    for i in 0..archive.len() {
        if let Ok(mut entry) = archive.by_index(i) {
            let name = entry.name().to_string();
            if name.ends_with(".class") {
                total_class += 1;
                
                let parts: Vec<&str> = name.split('/').collect();
                let class_name_with_ext = parts.last().unwrap_or(&"");
                let class_name = class_name_with_ext.replace(".class", "");

                if re_numeric.is_match(&class_name) { numeric_count += 1; }
                if re_unicode.is_match(&class_name) { unicode_count += 1; }
                if re_fw.is_match(&class_name) { fullwidth_count += 1; }
                if re_jp.is_match(&class_name) { japanese_count += 1; }
                if re_s1.is_match(&class_name) { single_letter_count += 1; }
                if re_s2.is_match(&class_name) { two_letter_count += 1; }
                if re_conf.is_match(&class_name) { confusion_count += 1; }

                if class_name.len() >= 3 && class_name.len() <= 8 && re_alpha.is_match(&class_name) {
                    let vowels = class_name.chars().filter(|c| "aeiouAEIOU".contains(*c)).count();
                    if vowels == 0 { no_vowel_count += 1; }
                    if re_cluster.is_match(&class_name) && (vowels as f32 / class_name.len() as f32) < 0.3 {
                        gibberish_count += 1;
                    }
                }

                if parts.len() > 1 {
                    for &seg in &parts[0..parts.len() - 1] {
                        if seg.len() == 1 {
                            single_char_pkg += 1;
                        }
                    }
                }

                if sample_size < 150000 && entry.size() < 100000 && entry.size() > 100 {
                    let mut buf = Vec::new();
                    if entry.read_to_end(&mut buf).is_ok() {
                        let ascii = String::from_utf8_lossy(&buf);
                        content_sample.push_str(&ascii);
                        sample_size += ascii.len();
                    }
                }
            }
        }
    }

    if total_class < 5 { return flags; }

    let pct = |n: usize| -> usize { ((n as f64 / total_class as f64) * 100.0).round() as usize };

    let num_pct = pct(numeric_count);
    let uni_pct = pct(unicode_count);
    let fw_pct = pct(fullwidth_count);
    let jp_pct = pct(japanese_count);
    let s1_pct = pct(single_letter_count);
    let s2_pct = pct(two_letter_count);
    let gib_pct = pct(gibberish_count);
    let nov_pct = pct(no_vowel_count);
    let conf_pct = pct(confusion_count);

    if num_pct >= 20 { flags.push(format!("Sayısal sınıf isimleri — Sınıfların %{}'sinin isimleri sadece sayılardan oluşuyor", num_pct)); }
    if uni_pct >= 10 { flags.push(format!("Unicode sınıf isimleri — Sınıfların %{}'si ASCII olmayan karakterler kullanıyor", uni_pct)); }
    if fw_pct > 0 { flags.push(format!("Geniş (Fullwidth) Unicode sınıf isimleri — Sınıfların %{}'si ａｂｃ/ＡＢＣ/０１２ karakterlerini kullanıyor ({} sınıf)", fw_pct, fullwidth_count)); }
    if jp_pct > 0 { flags.push(format!("Japonca kod gizleme (obfuscation) — Sınıfların %{}'si hiragana/katakana sınıf isimleri kullanıyor ({} sınıf)", jp_pct, japanese_count)); }
    if s1_pct >= 15 { flags.push(format!("Tek harfli sınıf isimleri — %{} ({} sınıf)", s1_pct, single_letter_count)); }
    if s2_pct >= 20 { flags.push(format!("İki harfli sınıf isimleri — %{} ({} sınıf)", s2_pct, two_letter_count)); }
    if gib_pct >= 5 { flags.push(format!("Anlamsız sınıf isimleri — %{}'si sesli harf içermiyor veya anlamsız sessiz harf kümeleri barındırıyor ({} sınıf)", gib_pct, gibberish_count)); }
    if nov_pct >= 8 { flags.push(format!("Sesli harfsiz sınıf isimleri — %{} ({} sınıf)", nov_pct, no_vowel_count)); }
    if conf_pct >= 3 { flags.push(format!("Kafa karıştırıcı sınıf isimleri (Il1O0/_) — %{} ({} sınıf)", conf_pct, confusion_count)); }
    if single_char_pkg >= 6 { flags.push(format!("Tek harfli paket yolları — {} adet a/b/c şeklinde yol bölümü mevcut", single_char_pkg)); }

    let re_fw_str = Regex::new(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}").unwrap();
    let fw_matches: Vec<_> = re_fw_str.find_iter(&content_sample).take(3).map(|m| m.as_str()).collect();
    if !fw_matches.is_empty() {
        flags.push(format!("Sınıf içeriğinde Geniş (Fullwidth) metinler — bulgu (örn. {})", fw_matches.join(", ")));
    }

    for (name, pats) in cheat_obfuscators {
        for pat in pats {
            if content_sample.contains(pat) {
                flags.push(format!("Bilinen hile gizleyici tespit edildi — {} (eşleşen: {})", name, pat));
                break;
            }
        }
    }

    flags
}

pub fn invoke_bypass_scan(file_path: &str) -> Vec<String> {
    let mut flags = Vec::new();
    
    let Ok(file) = File::open(file_path) else { return flags; };
    let Ok(mut archive) = ZipArchive::new(file) else { return flags; };

    let mut nested_jars = Vec::new();
    let mut outer_classes = 0;
    
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            let name = entry.name().to_string();
            if name.starts_with("META-INF/jars/") && name.ends_with(".jar") {
                let parts: Vec<&str> = name.split('/').collect();
                if let Some(n) = parts.last() {
                    nested_jars.push(n.to_string());
                }
            } else if name.ends_with(".class") {
                outer_classes += 1;
            }
        }
    }

    let maven_prefixes = ["com_", "org_", "net_", "io_", "dev_", "gs_", "xyz_", "app_", "me_"];
    for nj in &nested_jars {
        let base = nj.replace(".jar", "");
        let mut suspicious = true;
        if base.chars().any(|c| c.is_ascii_digit()) { suspicious = false; }
        for pfx in maven_prefixes {
            if base.to_lowercase().starts_with(pfx) { suspicious = false; break; }
        }
        if base.len() > 20 { suspicious = false; }
        
        if suspicious {
            flags.push(format!("Şüpheli iç içe JAR — sürüm yok, bilinmeyen bağımlılık: {}", nj));
        }
    }

    if nested_jars.len() == 1 && outer_classes < 3 {
        flags.push(format!("Boş kabuk — sadece {} kendi sınıf(lar)ı var, sardığı mod: {}", outer_classes, nested_jars[0]));
    }

    let mut runtime_exec = false;
    let mut http_download = false;
    let mut http_exfil = false;
    let mut obf_count = 0;

    for i in 0..archive.len() {
        if let Ok(mut entry) = archive.by_index(i) {
            let name = entry.name().to_string();
            if name.ends_with(".class") {
                let parts: Vec<&str> = name.split('/').collect();
                let mut max_consecutive = 0;
                let mut current = 0;
                for seg in parts {
                    if seg.len() == 1 {
                        current += 1;
                        if current > max_consecutive { max_consecutive = current; }
                    } else {
                        current = 0;
                    }
                }
                if max_consecutive >= 3 { obf_count += 1; }

                let mut buf = Vec::new();
                if entry.read_to_end(&mut buf).is_ok() {
                    let ascii = String::from_utf8_lossy(&buf);
                    if ascii.contains("java/lang/Runtime") && ascii.contains("getRuntime") && ascii.contains("exec") {
                        runtime_exec = true;
                    }
                    if ascii.contains("openConnection") && ascii.contains("HttpURLConnection") && ascii.contains("FileOutputStream") {
                        http_download = true;
                    }
                    if ascii.contains("openConnection") && ascii.contains("setDoOutput") && ascii.contains("getOutputStream") && ascii.contains("getProperty") {
                        http_exfil = true;
                    }
                }
            }
        }
    }

    let total_classes = outer_classes;
    let obf_pct = if total_classes >= 10 { ((obf_count as f64 / total_classes as f64) * 100.0).round() as usize } else { 0 };

    if runtime_exec && obf_pct >= 25 {
        flags.push("Gizlenmiş kodda Runtime.exec() — işletim sisteminde zararlı komut çalıştırabilir".to_string());
    }
    if http_download {
        flags.push("HTTP dosya indirme — çalışma zamanında uzak sunucudan dosya indirip yazar".to_string());
    }
    if http_exfil {
        flags.push("HTTP POST veri sızdırma — sistem verilerini harici bir sunucuya gönderir".to_string());
    }
    if obf_pct >= 25 {
        flags.push(format!("Yoğun kod gizleme — Sınıfların %{}'si tek harfli paket yolları (a/b/c) kullanıyor", obf_pct));
    }

    flags
}

pub fn check_usn_replace(file_path: &str) -> Option<String> {
    if let Ok(metadata) = std::fs::metadata(file_path) {
        if let (Ok(created), Ok(modified)) = (metadata.created(), metadata.modified()) {
            let now = std::time::SystemTime::now();
            let mut is_recent = false;
            let mut recent_time = created;

            // Check if created or modified within last 12 hours
            if let Ok(duration) = now.duration_since(created) {
                if duration.as_secs() < 12 * 3600 {
                    is_recent = true;
                    recent_time = created;
                }
            }
            if let Ok(duration) = now.duration_since(modified) {
                if duration.as_secs() < 12 * 3600 {
                    is_recent = true;
                    if modified > recent_time {
                        recent_time = modified;
                    }
                }
            }

            if is_recent {
                use chrono::{DateTime, Local};
                let dt: DateTime<Local> = recent_time.into();
                return Some(dt.format("%d.%m.%Y %H:%M:%S").to_string());
            }
        }
    }
    None
}
