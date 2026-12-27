use std::os::windows::process::CommandExt;
use std::process::Command;

use serde_json::Value;

use crate::i18n::Texts;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SCAN_SCRIPT: &str = include_str!("netscan.ps1");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceCategory {
    Windows,
    Android,
    Ios,
    #[default]
    Other,
}

#[derive(Clone, Default)]
pub struct NetDevice {
    pub hostname: String,
    pub ip: String,
    pub mac: String,
    pub category: DeviceCategory,
}

#[derive(Clone, Default)]
pub struct NetScan {
    pub devices: Vec<NetDevice>,
    pub error: Option<String>,
}

/// Scans the local network through PowerShell (ping sweep, ARP, mDNS, port probes).
pub fn scan(t: Texts) -> NetScan {
    let mut result = NetScan::default();

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let script_path = std::env::temp_dir().join(format!(
        "rusttime_netscan_{}_{}.ps1",
        std::process::id(),
        stamp
    ));
    if std::fs::write(&script_path, SCAN_SCRIPT).is_err() {
        result.error = Some(t.powershell_failed.to_owned());
        return result;
    }

    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = std::fs::remove_file(&script_path);

    let output = match output {
        Ok(output) => output,
        Err(_) => {
            result.error = Some(t.powershell_failed.to_owned());
            return result;
        }
    };

    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let json: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            result.error = Some(if detail.is_empty() {
                t.parse_failed.to_owned()
            } else {
                detail
            });
            return result;
        }
    };

    result.error = json
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let devices = match json.get("devices") {
        Some(Value::Array(items)) => items.clone(),
        Some(object @ Value::Object(_)) => vec![object.clone()],
        _ => Vec::new(),
    };
    for value in devices {
        let category = match value.get("kind").and_then(Value::as_str).unwrap_or("") {
            "windows" => DeviceCategory::Windows,
            "android" => DeviceCategory::Android,
            "ios" => DeviceCategory::Ios,
            _ => DeviceCategory::Other,
        };
        let ip = value
            .get("ip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if ip.is_empty() {
            continue;
        }
        result.devices.push(NetDevice {
            hostname: value
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            ip,
            mac: value
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            category,
        });
    }

    result.devices.sort_by(|a, b| {
        ip_key(&a.ip)
            .cmp(&ip_key(&b.ip))
            .then_with(|| a.hostname.to_lowercase().cmp(&b.hostname.to_lowercase()))
    });
    result
}

fn ip_key(ip: &str) -> (u8, u8, u8, u8) {
    let mut parts = ip.split('.').map(|part| part.parse::<u8>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}
