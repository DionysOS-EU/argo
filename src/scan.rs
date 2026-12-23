use std::collections::HashMap;

pub const SCAN_SCRIPT: &str = include_str!("scan.ps1");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firmware {
    Uefi,
    Bios,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitLocker {
    On,
    Off,
    Encrypting,
    Decrypting,
    Suspended,
    Locked,
}

impl BitLocker {
    pub fn needs_recovery_key(self) -> bool {
        !matches!(self, BitLocker::Off)
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PcInfo {
    pub lang: Option<String>,
    pub windows: Option<String>,
    pub arch: Option<String>,
    pub ram_mb: Option<u64>,
    pub cpu: Option<String>,
    pub free_gb: Option<f64>,
    pub disk_gb: Option<f64>,
    pub firmware: Option<Firmware>,
    pub bitlocker: Option<BitLocker>,
    pub wifi: Option<String>,
    pub gpu: Option<String>,
    pub battery: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanResult {
    pub pc: PcInfo,
    pub apps: Vec<InstalledApp>,
}

pub fn parse_scan(input: &str) -> ScanResult {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut result = ScanResult::default();
    let mut seen_apps: HashMap<String, usize> = HashMap::new();

    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }

        let mut parts = line.splitn(3, '\t');
        let kind = match parts.next() {
            Some(k) => k.trim(),
            None => continue,
        };
        let first = match parts.next() {
            Some(v) => v.trim(),
            None => continue,
        };
        let second = parts.next().map(str::trim).unwrap_or("");

        match kind {
            "pc" => parse_pc_field(&mut result.pc, first, second),
            "app" => {
                if first.is_empty() {
                    continue;
                }
                let publisher = if second.is_empty() {
                    None
                } else {
                    Some(second.to_string())
                };
                let dedup_key = first.to_lowercase();
                if let Some(&idx) = seen_apps.get(&dedup_key) {
                    if result.apps[idx].publisher.is_none() && publisher.is_some() {
                        result.apps[idx].publisher = publisher;
                    }
                } else {
                    let idx = result.apps.len();
                    seen_apps.insert(dedup_key, idx);
                    result.apps.push(InstalledApp {
                        name: first.to_string(),
                        publisher,
                    });
                }
            }
            _ => {}
        }
    }

    result
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_gb(value: &str) -> Option<f64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains(',') && !trimmed.contains('.') {
        trimmed.replace(',', ".")
    } else {
        trimmed.to_string()
    };
    let parsed = normalized.parse::<f64>().ok()?;
    if parsed.is_finite() && parsed >= 0.0 {
        Some(parsed)
    } else {
        None
    }
}

fn parse_pc_field(pc: &mut PcInfo, key: &str, value: &str) {
    let key = key.to_ascii_lowercase();
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }

    match key.as_str() {
        "lang" => pc.lang = non_empty(trimmed),
        "windows" => pc.windows = non_empty(trimmed),
        "arch" => pc.arch = non_empty(trimmed),
        "ram_mb" => pc.ram_mb = trimmed.parse::<u64>().ok().filter(|&v| v > 0),
        "cpu" => pc.cpu = non_empty(trimmed),
        "free_gb" => pc.free_gb = parse_gb(trimmed),
        "disk_gb" => pc.disk_gb = parse_gb(trimmed).filter(|&v| v > 0.0),
        "firmware" => {
            pc.firmware = match trimmed.to_ascii_lowercase().as_str() {
                "uefi" => Some(Firmware::Uefi),
                "bios" | "legacy" => Some(Firmware::Bios),
                _ => None,
            };
        }
        "bitlocker" => {
            pc.bitlocker = match trimmed.to_ascii_lowercase().as_str() {
                "on" | "1" | "yes" | "true" => Some(BitLocker::On),
                "off" | "2" | "no" | "false" => Some(BitLocker::Off),
                "encrypting" | "3" => Some(BitLocker::Encrypting),
                "decrypting" | "4" => Some(BitLocker::Decrypting),
                "suspended" | "5" => Some(BitLocker::Suspended),
                "locked" | "6" => Some(BitLocker::Locked),
                _ => None,
            };
        }
        "wifi" => pc.wifi = non_empty(trimmed),
        "gpu" => pc.gpu = non_empty(trimmed),
        "battery" => {
            pc.battery = match trimmed.to_ascii_lowercase().as_str() {
                "yes" | "true" | "1" => Some(true),
                "no" | "false" | "0" => Some(false),
                _ => None,
            };
        }
        _ => {}
    }
}

#[cfg(windows)]
pub fn run_scan() -> Result<ScanResult, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("Could not start PowerShell: {err}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        // Feed the script in a thread so large stdout can never block stdin.
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(SCAN_SCRIPT.as_bytes());
            let _ = stdin.write_all(b"\n");
        });
        let output = child
            .wait_with_output()
            .map_err(|err| format!("Could not read scan output: {err}"))?;
        let _ = writer.join();
        let text = String::from_utf8_lossy(&output.stdout);
        return Ok(parse_scan(&text));
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("Could not read scan output: {err}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_scan(&text))
}

#[cfg(not(windows))]
pub fn run_scan() -> Result<ScanResult, String> {
    Err("Live scanning only runs on Windows. Use --from FILE to read a saved scan.".to_string())
}
