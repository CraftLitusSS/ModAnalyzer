use sysinfo::{System, Process};

pub fn scan_jvm() -> Vec<String> {
    let mut flags = Vec::new();
    
    // We only need processes, no need to refresh disks/networks
    let mut sys = System::new_all();
    sys.refresh_all();
    
    for process in sys.processes().values() {
        let name = process.name().to_string_lossy().to_lowercase();
        if name.contains("java") || name.contains("javaw") {
            let cmd_parts: Vec<String> = process.cmd().iter().map(|s| s.to_string_lossy().into_owned()).collect();
            let cmd = cmd_parts.join(" ");
            let re = regex::Regex::new(r#"-javaagent:([^\s"]+)"#).unwrap();
            for cap in re.captures_iter(&cmd) {
                if let Some(agent) = cap.get(1) {
                    let path = agent.as_str().trim_matches('"').trim_matches('\'');
                    let fname = std::path::Path::new(path)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_lowercase();
                        
                    let legit = ["jmxremote", "yjp", "jrebel", "newrelic", "jacoco", "theseus"];
                    let mut is_legit = false;
                    for l in legit {
                        if fname.contains(l) {
                            is_legit = true;
                            break;
                        }
                    }
                    if !is_legit {
                        flags.push(format!("JVM Ajanı (Agent) — -javaagent:{} (yol: {})", fname, path));
                    }
                }
            }
            
            let suspicious = vec![
                ("-Xbootclasspath/p:", "bootstrap classpath'in başına eklenir, temel Java sınıflarını geçersiz kılar"),
                ("-Xbootclasspath/a:", "bootstrap classpath'in sonuna eklenir, classloader hiyerarşisinin altına enjekte olur"),
                ("-agentlib:jdwp", "JDWP hata ayıklama ajanı, uzaktan hata ayıklama aktif"),
                ("-agentpath:", "yerel ajan yüklü, Java güvenlik alanını (sandbox) atlar"),
            ];
            
            for (flag, desc) in suspicious {
                if cmd.contains(flag) {
                    flags.push(format!("Şüpheli JVM parametresi — {} ({})", flag, desc));
                }
            }
        }
    }
    
    flags
}
