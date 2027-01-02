use crate::discovery::Device;
use rusqlite::{params, Connection};
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct HistoryEntry {
    pub id: i64,
    pub scanned_at: i64,
    pub targets: String,
    pub duration_ms: i64,
    pub device_count: i64,
    pub status: String,
}

fn database_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .or_else(|| std::env::var_os("HOME"))
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .ok_or_else(|| "Could not determine a local data directory.".to_string())?;
    let folder = base.join("WITN");
    std::fs::create_dir_all(&folder)
        .map_err(|e| format!("Could not create WITN data folder: {e}"))?;
    Ok(folder.join("history.db"))
}

fn connect() -> Result<Connection, String> {
    let connection = Connection::open(database_path()?)
        .map_err(|e| format!("Could not open scan history database: {e}"))?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS scans (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             scanned_at INTEGER NOT NULL,
             targets TEXT NOT NULL,
             duration_ms INTEGER NOT NULL,
             device_count INTEGER NOT NULL,
             devices_json TEXT NOT NULL
         );",
        )
        .map_err(|e| format!("Could not initialize scan history database: {e}"))?;
    let columns = {
        let mut statement = connection
            .prepare("PRAGMA table_info(scans)")
            .map_err(|e| format!("Could not inspect scan history schema: {e}"))?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Could not inspect scan history schema: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Could not inspect scan history column: {e}"))?
    };
    let has_status = columns.iter().any(|name| name == "status");
    if !has_status {
        connection
            .execute(
                "ALTER TABLE scans ADD COLUMN status TEXT NOT NULL DEFAULT 'Completed'",
                [],
            )
            .map_err(|e| format!("Could not update scan history schema: {e}"))?;
    }
    Ok(connection)
}

pub fn save_scan(
    targets: &str,
    duration_ms: u128,
    devices: &[Device],
    status: &str,
) -> Result<(), String> {
    let connection = connect()?;
    let json = serde_json::to_string(devices)
        .map_err(|e| format!("Could not serialize scan results: {e}"))?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?
        .as_secs() as i64;
    connection.execute(
        "INSERT INTO scans (scanned_at, targets, duration_ms, device_count, devices_json, status) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![timestamp, targets, duration_ms.min(i64::MAX as u128) as i64, devices.len() as i64, json, status],
    ).map_err(|e| format!("Could not save scan history: {e}"))?;
    Ok(())
}

/// Replace the most recently saved scan snapshot with the current inventory.
/// Used after optional Nmap enrichment so history matches the on-screen results.
pub fn update_latest_scan_devices(devices: &[Device]) -> Result<(), String> {
    let connection = connect()?;
    let json = serde_json::to_string(devices)
        .map_err(|e| format!("Could not serialize scan results: {e}"))?;
    let updated = connection
        .execute(
            "UPDATE scans
             SET devices_json = ?1, device_count = ?2
             WHERE id = (SELECT id FROM scans ORDER BY scanned_at DESC, id DESC LIMIT 1)",
            params![json, devices.len() as i64],
        )
        .map_err(|e| format!("Could not update the latest scan history entry: {e}"))?;
    if updated == 0 {
        return Err("No saved scan is available to update with Nmap results.".into());
    }
    Ok(())
}

pub fn delete_scan(id: i64) -> Result<(), String> {
    let connection = connect()?;
    connection
        .execute("DELETE FROM scans WHERE id = ?1", [id])
        .map_err(|e| format!("Could not delete scan history entry: {e}"))?;
    Ok(())
}

pub fn delete_all_scans() -> Result<usize, String> {
    let connection = connect()?;
    let deleted = connection
        .execute("DELETE FROM scans", [])
        .map_err(|e| format!("Could not delete scan history: {e}"))?;
    Ok(deleted)
}

pub fn apply_retention(days: u32) -> Result<usize, String> {
    let connection = connect()?;
    let cutoff = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(
            u64::from(days) * 24 * 60 * 60,
        ))
        .ok_or_else(|| "Invalid history retention period.".to_string())?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?
        .as_secs() as i64;
    let deleted = connection
        .execute("DELETE FROM scans WHERE scanned_at < ?1", [cutoff])
        .map_err(|e| format!("Could not apply history retention: {e}"))?;
    Ok(deleted)
}

pub fn database_size_bytes() -> Result<u64, String> {
    let path = database_path()?;
    match std::fs::metadata(&path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(format!("Could not read history database size: {error}")),
    }
}

pub fn list_scans() -> Result<Vec<HistoryEntry>, String> {
    let connection = connect()?;
    let mut statement = connection.prepare(
        "SELECT id, scanned_at, targets, duration_ms, device_count, status FROM scans ORDER BY scanned_at DESC, id DESC LIMIT 500"
    ).map_err(|e| format!("Could not read scan history: {e}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(HistoryEntry {
                id: row.get(0)?,
                scanned_at: row.get(1)?,
                targets: row.get(2)?,
                duration_ms: row.get(3)?,
                device_count: row.get(4)?,
                status: row.get(5)?,
            })
        })
        .map_err(|e| format!("Could not read scan history: {e}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Could not read scan history row: {e}"))
}

#[derive(Clone, Debug, Default)]
pub struct ScanComparison {
    pub added: Vec<Device>,
    pub removed: Vec<Device>,
    pub changed: Vec<DeviceChange>,
}

#[derive(Clone, Debug)]
pub struct DeviceChange {
    pub ip: std::net::Ipv4Addr,
    pub details: Vec<String>,
}

pub fn compare_devices(older: &[Device], newer: &[Device]) -> ScanComparison {
    use std::collections::BTreeMap;
    let old: BTreeMap<_, _> = older.iter().map(|device| (device.ip, device)).collect();
    let new: BTreeMap<_, _> = newer.iter().map(|device| (device.ip, device)).collect();
    let mut comparison = ScanComparison::default();

    for (ip, device) in &new {
        match old.get(ip) {
            None => comparison.added.push((**device).clone()),
            Some(previous) => {
                let mut details = Vec::new();
                if previous.hostname != device.hostname {
                    details.push("Hostname changed".to_string());
                }
                if previous.mac_address != device.mac_address {
                    details.push("MAC address changed".to_string());
                }
                if previous.manufacturer != device.manufacturer {
                    details.push("Manufacturer changed".to_string());
                }
                if previous.device_type != device.device_type
                    || previous.device_type_source != device.device_type_source
                {
                    details.push("Device classification changed".to_string());
                }
                if previous.os_fingerprint_source != device.os_fingerprint_source {
                    details.push("OS fingerprint source changed".to_string());
                }
                if previous.open_ports != device.open_ports {
                    details.push("Open TCP ports changed".to_string());
                }
                if previous.icmp_response_ms != device.icmp_response_ms {
                    details.push("ICMP response status changed".to_string());
                }
                if previous.udp_responsive_ports != device.udp_responsive_ports {
                    details.push("UDP protocol responses changed".to_string());
                }
                if previous.os_fingerprint != device.os_fingerprint {
                    details.push("OS fingerprint changed".to_string());
                }
                if previous.services != device.services {
                    details.push("Detected services changed".to_string());
                }
                if !details.is_empty() {
                    comparison.changed.push(DeviceChange { ip: *ip, details });
                }
            }
        }
    }
    for (ip, device) in &old {
        if !new.contains_key(ip) {
            comparison.removed.push((**device).clone());
        }
    }
    comparison
}

pub fn load_devices(id: i64) -> Result<Vec<Device>, String> {
    let connection = connect()?;
    let json: String = connection
        .query_row(
            "SELECT devices_json FROM scans WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .map_err(|e| format!("Could not load the selected scan: {e}"))?;
    serde_json::from_str(&json).map_err(|e| format!("Saved scan data could not be decoded: {e}"))
}

fn csv_field(value: &str) -> String {
    // Neutralize spreadsheet formula injection while keeping the original text readable.
    let sanitized = if value.starts_with(['=', '+', '-', '@', '\t']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if sanitized
        .chars()
        .any(|character| matches!(character, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", sanitized.replace('"', "\"\""))
    } else {
        sanitized
    }
}

fn csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_field(field))
        .collect::<Vec<_>>()
        .join(",")
}

fn device_csv_fields(device: &Device) -> Vec<String> {
    vec![
        device.ip.to_string(),
        device.hostname.clone().unwrap_or_default(),
        device.hostname_source.clone().unwrap_or_default(),
        device.mac_address.clone().unwrap_or_default(),
        device.manufacturer.clone().unwrap_or_default(),
        device.device_type.clone().unwrap_or_default(),
        device.device_type_source.clone().unwrap_or_default(),
        device.os_fingerprint_source.clone().unwrap_or_default(),
        device
            .open_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("; "),
        device.os_fingerprint.clone().unwrap_or_default(),
        device
            .os_accuracy
            .map(|value| value.to_string())
            .unwrap_or_default(),
        device.services.join("; "),
        device
            .response_ms
            .map(|value| value.to_string())
            .unwrap_or_default(),
        device
            .icmp_response_ms
            .map(|value| value.to_string())
            .unwrap_or_default(),
        device
            .udp_responsive_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("; "),
    ]
}

pub fn export_inventory_csv(devices: &[Device]) -> String {
    let mut output = String::from("IP address,Hostname,Hostname source,MAC address,Manufacturer,Device type,Device type source,OS fingerprint source,Open TCP ports,OS fingerprint,OS accuracy percent,Detected services,Probe duration ms,ICMP response ms,UDP protocol responses\n");
    for device in devices {
        output.push_str(&csv_row(&device_csv_fields(device)));
        output.push('\n');
    }
    output
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn report_map_groups<'a>(devices: &'a [Device], targets: &str) -> Vec<(String, Vec<&'a Device>)> {
    let mut groups: Vec<(String, Vec<&Device>)> = Vec::new();
    let mut assigned = std::collections::HashSet::new();
    for entry in targets
        .split(['\n', ',', ';'])
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if let Ok(network) = entry.parse::<ipnet::Ipv4Net>() {
            let members: Vec<&Device> = devices
                .iter()
                .filter(|device| network.contains(&device.ip) && assigned.insert(device.ip))
                .collect();
            if !members.is_empty() {
                groups.push((network.to_string(), members));
            }
        } else if let Ok(ip) = entry.parse::<std::net::Ipv4Addr>() {
            let members: Vec<&Device> = devices
                .iter()
                .filter(|device| device.ip == ip && assigned.insert(device.ip))
                .collect();
            if !members.is_empty() {
                groups.push((format!("{ip}/32"), members));
            }
        }
    }
    let remaining: Vec<&Device> = devices
        .iter()
        .filter(|device| !assigned.contains(&device.ip))
        .collect();
    if !remaining.is_empty() {
        groups.push(("Other discovered devices".into(), remaining));
    }
    if groups.is_empty() && !devices.is_empty() {
        groups.push(("Discovered devices".into(), devices.iter().collect()));
    }
    groups
}

fn pdf_escape(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            '(' => "\\(".to_string(),
            ')' => "\\)".to_string(),
            '\\' => "\\\\".to_string(),
            c if c.is_ascii() && !c.is_control() => c.to_string(),
            _ => "?".to_string(),
        })
        .collect()
}

pub fn export_noc_html(
    devices: &[Device],
    targets: &str,
    gateway: Option<std::net::Ipv4Addr>,
    checked: usize,
    total: usize,
    status: &str,
) -> String {
    let generated = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let identified = devices
        .iter()
        .filter(|device| device.mac_address.is_some())
        .count();
    let gateway_text = gateway
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "Unavailable".into());
    let groups = report_map_groups(devices, targets);
    let mut map_sections = String::new();
    for (range, members) in &groups {
        map_sections.push_str(&format!(
            "<section class=\"range\"><div class=\"range-head\"><strong>{}</strong><span>{} HOST{}</span></div><div class=\"nodes\">",
            html_escape(range), members.len(), if members.len() == 1 { "" } else { "S" }
        ));
        for device in members {
            let evidence = if !device.open_ports.is_empty() {
                ("TCP response", "tcp")
            } else if device.icmp_response_ms.is_some() {
                ("ICMP reply", "icmp")
            } else if !device.udp_responsive_ports.is_empty() {
                ("DNS / NTP UDP response", "udp")
            } else if device.mac_address.is_some() {
                ("MAC observed", "mac")
            } else {
                ("IP observed", "ip")
            };
            map_sections.push_str(&format!(
                "<article class=\"node\"><div class=\"node-top\"><span class=\"dot {}\"></span><strong>{}</strong></div><div class=\"ip\">{}</div><div class=\"node-meta\">{} · {}<br>{} ({})</div><div class=\"node-foot\"><span>{}</span><span>{}</span></div></article>",
                evidence.1,
                html_escape(device.hostname.as_deref().filter(|v| !v.trim().is_empty()).unwrap_or("Unknown device")),
                device.ip,
                html_escape(device.manufacturer.as_deref().unwrap_or("Manufacturer unknown")),
                html_escape(device.mac_address.as_deref().unwrap_or("MAC unavailable")),
                html_escape(device.device_type.as_deref().unwrap_or("Unclassified")),
                html_escape(device.device_type_source.as_deref().unwrap_or("no source")),
                evidence.0,
                if device.open_ports.is_empty() { "No TCP ports".into() } else { format!("TCP {}", device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")) }
            ));
        }
        map_sections.push_str("</div></section>");
    }
    if map_sections.is_empty() {
        map_sections
            .push_str("<div class=\"empty\">No devices were discovered in this scan.</div>");
    }

    let mut rows = String::new();
    for device in devices {
        rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            device.ip,
            html_escape(device.hostname.as_deref().unwrap_or("Unknown")),
            html_escape(device.mac_address.as_deref().unwrap_or("—")),
            html_escape(device.manufacturer.as_deref().unwrap_or("Unknown")),
            html_escape(&format!("{} ({})", device.device_type.as_deref().unwrap_or("Unclassified"), device.device_type_source.as_deref().unwrap_or("no source"))),
            html_escape(&device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
            html_escape(&format!("{} ({})", device.os_fingerprint.as_deref().unwrap_or("Not fingerprinted"), device.os_fingerprint_source.as_deref().unwrap_or("source unavailable"))),
            device.response_ms.map(|v| format!("{v}")).unwrap_or_else(|| "—".into()),
            device.icmp_response_ms.map(|v| format!("{v}")).unwrap_or_else(|| "—".into()),
            html_escape(&device.udp_responsive_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"10\" class=\"empty\">No devices were discovered.</td></tr>",
        );
    }

    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WITN | Network Operations Report</title><style>
:root{{--ink:#172433;--muted:#627386;--line:#dce4eb;--paper:#fff;--canvas:#eef2f6;--navy:#102438;--teal:#087f8c;}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--canvas);color:var(--ink);font:13px/1.5 "Segoe UI",Arial,sans-serif}}
.toolbar{{position:sticky;top:0;z-index:5;background:#102438;color:#fff;padding:10px max(24px,calc((100% - 1180px)/2));display:flex;justify-content:space-between;align-items:center}}
.toolbar button{{border:0;border-radius:6px;padding:8px 14px;background:#19b6b1;color:#062b34;font-weight:700;cursor:pointer}}
main{{max-width:1180px;margin:28px auto;background:var(--paper);box-shadow:0 8px 32px #1d344018}}
.cover{{padding:42px 48px 34px;background:linear-gradient(120deg,#102438,#17465a);color:#fff}}
.brand{{font-size:11px;letter-spacing:2px;text-transform:uppercase;color:#8ee3df;font-weight:700}}
h1{{font-size:30px;line-height:1.15;margin:12px 0 8px;letter-spacing:-.5px}}.subtitle{{color:#c4d5df;font-size:14px}}
.cover-meta{{display:flex;gap:28px;flex-wrap:wrap;margin-top:30px;color:#d8e5eb;font-size:12px}}.cover-meta b{{color:#fff}}
.content{{padding:30px 48px 42px}}.section-kicker{{font-size:10px;letter-spacing:1.6px;color:var(--teal);font-weight:800;text-transform:uppercase}}
h2{{font-size:19px;margin:4px 0 18px}}.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0 24px}}
.metric{{border:1px solid var(--line);border-radius:9px;padding:15px 16px;background:#fbfcfd}}.metric strong{{display:block;font-size:26px;line-height:1.2;color:#087f8c}}.metric span{{color:var(--muted);font-size:11px}}
.details{{display:grid;grid-template-columns:1fr 1fr;gap:0 26px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:12px 0}}
.detail{{padding:7px 0;min-width:0}}.detail label{{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.8px}}.detail strong{{display:block;overflow-wrap:anywhere;font-size:12px}}
.legend{{display:flex;gap:18px;flex-wrap:wrap;margin:20px 0;color:var(--muted);font-size:11px}}.legend i,.dot{{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}}
.tcp{{background:#159b67}}.icmp{{background:#d38a22}}.mac{{background:#078fbd}}.ip{{background:#8794a3}}.udp{{background:#aa78e6}}
.page-break{{break-before:page;page-break-before:always}}.map-page,.inventory-page{{padding:38px 44px 42px;min-height:95vh}}
.page-heading{{display:flex;justify-content:space-between;align-items:end;border-bottom:2px solid var(--teal);padding-bottom:14px;margin-bottom:20px;gap:18px}}
.page-heading h2{{font-size:22px;margin:4px 0 0}}.page-heading p{{color:var(--muted);font-size:11px;margin:0;text-align:right}}
.range{{border:1px solid var(--line);border-radius:9px;margin:0 0 16px;overflow:hidden;break-inside:avoid}}
.range-head{{background:#edf4f6;padding:10px 14px;display:flex;justify-content:space-between;color:#183b4b;font-size:12px}}
.range-head span{{font-size:10px;color:var(--teal);font-weight:800;letter-spacing:.8px}}
.nodes{{padding:12px;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}}
.node{{border:1px solid var(--line);border-radius:7px;padding:11px;min-width:0;background:#fff;break-inside:avoid}}
.node-top{{display:flex;align-items:center;gap:6px;font-size:12px}}.node-top strong{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.node .dot{{width:9px;height:9px;flex:none;margin:0}}.node .ip{{font:12px Consolas,monospace;color:#087f8c;margin:5px 0}}.udp{{background:#aa78e6}}
.node-meta{{font-size:10px;color:var(--muted);overflow-wrap:anywhere;min-height:28px}}
.node-foot{{display:flex;justify-content:space-between;gap:8px;border-top:1px solid #edf1f4;margin-top:8px;padding-top:7px;font-size:9px;color:#526273}}
.inventory-page table{{width:100%;border-collapse:collapse;font-size:10px;table-layout:fixed}}
th{{background:#eaf1f5;color:#294354;text-align:left;font-size:9px;text-transform:uppercase;letter-spacing:.5px;padding:9px 7px}}
td{{padding:8px 7px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}}
tbody tr:nth-child(even){{background:#f8fafb}}.mono{{font-family:Consolas,monospace}}.empty{{color:var(--muted);text-align:center;padding:24px}}
footer{{border-top:1px solid var(--line);margin-top:28px;padding-top:12px;color:var(--muted);font-size:10px}}
@media(max-width:760px){{main{{margin:0}}.cover,.content,.map-page,.inventory-page{{padding:24px}}.metrics{{grid-template-columns:repeat(2,1fr)}}.nodes{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
@media print{{@page{{size:landscape;margin:12mm}}body{{background:#fff}}.toolbar{{display:none}}main{{max-width:none;margin:0;box-shadow:none}}.cover{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}.metric,.range-head,th{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}.content,.map-page,.inventory-page{{padding:8mm}}.map-page{{break-before:page;page-break-before:always}}.inventory-page{{break-before:page;page-break-before:always}}.range,.node,tr{{break-inside:avoid;page-break-inside:avoid}}thead{{display:table-header-group}}}}
</style></head><body>
<div class="toolbar"><strong>WITN · Network Operations Report</strong><button onclick="window.print()">Print / Save as PDF</button></div>
<main>
<section class="cover"><div class="brand">WITN · Know what's connected</div><h1>Network Operations Report</h1><div class="subtitle">A concise record of network discovery observations</div>
<div class="cover-meta"><span>Generated <b>{generated}</b></span><span>Scan status <b>{status}</b></span><span>Report type <b>Discovery summary</b></span></div></section>
<section class="content"><div class="section-kicker">01 / Executive summary</div><h2>Network overview</h2>
<div class="metrics"><div class="metric"><strong>{devices}</strong><span>Discovered devices</span></div><div class="metric"><strong>{checked} / {total}</strong><span>Addresses checked</span></div><div class="metric"><strong>{identified}</strong><span>MAC addresses observed</span></div><div class="metric"><strong>{gateway_count}</strong><span>Default gateway detected</span></div></div>
<div class="details"><div class="detail"><label>Scan status</label><strong>{status}</strong></div><div class="detail"><label>Default gateway</label><strong>{gateway}</strong></div><div class="detail"><label>Target ranges</label><strong>{targets}</strong></div><div class="detail"><label>Observation scope</label><strong>TCP, optional ICMP, DNS/NTP UDP, local neighbor cache</strong></div></div>
<div class="legend"><span><i class="tcp"></i>TCP response</span><span><i class="icmp"></i>ICMP reply</span><span><i class="mac"></i>MAC observed</span><span><i class="ip"></i>IP observed only</span><span><i class="udp"></i>DNS / NTP UDP response</span></div>
<footer>WITN reports best-effort observations. Scan-range grouping is inferred from the target ranges and does not represent verified physical links. A missing response does not establish that a device is offline. Only scan networks you are authorized to assess.</footer></section>
<section class="map-page page-break"><div class="page-heading"><div><div class="section-kicker">02 / Scan topology listing</div><h2>Scan-range inventory map</h2></div><p>{devices} devices · {groups_count} scan group(s)<br>Groups reflect supplied target ranges, not physical links.</p></div>{map_sections}
<footer>Evidence markers describe the strongest available observation for each endpoint. Default gateway information is taken from the workstation's active IPv4 routing table; it is not a discovered switch connection.</footer></section>
<section class="inventory-page page-break"><div class="page-heading"><div><div class="section-kicker">03 / Asset register</div><h2>Network asset inventory</h2></div><p>{devices} records<br>Sorted in scan result order</p></div>
<table><colgroup><col style="width:9%"><col style="width:13%"><col style="width:12%"><col style="width:11%"><col style="width:8%"><col style="width:15%"><col style="width:10%"><col style="width:6%"><col style="width:6%"><col style="width:10%"></colgroup>
<thead><tr><th>IP address</th><th>Hostname</th><th>MAC address</th><th>Manufacturer</th><th>Device type / evidence</th><th>TCP ports</th><th>OS fingerprint</th><th>TCP ms</th><th>ICMP ms</th><th>UDP replies</th></tr></thead><tbody>{rows}</tbody></table>
<footer>Response times are measured by the corresponding probe and are not service-health measurements. OS fingerprints are estimates when supplied by Nmap.</footer></section>
</main></body></html>"#,
        generated = html_escape(&generated),
        status = html_escape(status),
        devices = devices.len(),
        checked = checked,
        total = total,
        identified = identified,
        gateway_count = if gateway.is_some() { 1 } else { 0 },
        gateway = html_escape(&gateway_text),
        targets = html_escape(targets),
        groups_count = groups.len(),
        map_sections = map_sections,
        rows = rows
    )
}

type PdfDrawItem = (f32, f32, f32, String, (u8, u8, u8));
type PdfPage = Vec<PdfDrawItem>;

pub fn export_noc_pdf(
    devices: &[Device],
    targets: &str,
    gateway: Option<std::net::Ipv4Addr>,
    checked: usize,
    total: usize,
    status: &str,
) -> Vec<u8> {
    // Landscape report pages: executive summary, dedicated scan-range map,
    // then paginated asset register. The map is always its own page.
    let mut pages: Vec<PdfPage> = Vec::new();
    let mut summary = Vec::new();
    let add =
        |items: &mut PdfPage, x: f32, y: f32, size: f32, text: String, color: (u8, u8, u8)| {
            items.push((x, y, size, text, color));
        };
    add(
        &mut summary,
        42.0,
        545.0,
        9.0,
        "WITN  /  KNOW WHAT'S CONNECTED".into(),
        (8, 127, 140),
    );
    add(
        &mut summary,
        42.0,
        505.0,
        25.0,
        "Network Operations Report".into(),
        (20, 39, 55),
    );
    add(
        &mut summary,
        42.0,
        484.0,
        10.0,
        format!(
            "Generated {}   |   Status: {}",
            chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
            status
        ),
        (90, 108, 124),
    );
    add(
        &mut summary,
        42.0,
        435.0,
        10.0,
        "EXECUTIVE SUMMARY".into(),
        (8, 127, 140),
    );
    let identified = devices
        .iter()
        .filter(|device| device.mac_address.is_some())
        .count();
    let metrics = [
        (42.0, format!("{}", devices.len()), "DISCOVERED DEVICES"),
        (235.0, format!("{checked} / {total}"), "ADDRESSES CHECKED"),
        (428.0, format!("{identified}"), "MAC OBSERVED"),
        (
            621.0,
            if gateway.is_some() {
                "Detected".into()
            } else {
                "Unavailable".into()
            },
            "DEFAULT GATEWAY",
        ),
    ];
    for (x, value, label) in metrics {
        add(&mut summary, x, 390.0, 23.0, value, (8, 127, 140));
        add(&mut summary, x, 370.0, 8.0, label.into(), (90, 108, 124));
    }
    add(
        &mut summary,
        42.0,
        325.0,
        9.0,
        "SCAN DETAILS".into(),
        (8, 127, 140),
    );
    add(
        &mut summary,
        42.0,
        300.0,
        10.0,
        format!("Target ranges: {}", targets),
        (35, 52, 67),
    );
    add(
        &mut summary,
        42.0,
        278.0,
        10.0,
        format!(
            "Default gateway: {}",
            gateway
                .map(|v| v.to_string())
                .unwrap_or_else(|| "Unavailable".into())
        ),
        (35, 52, 67),
    );
    add(
        &mut summary,
        42.0,
        230.0,
        9.0,
        "EVIDENCE LEGEND".into(),
        (8, 127, 140),
    );
    for (i, label) in [
        "TCP port responded",
        "ICMP echo replied",
        "DNS / NTP UDP response",
        "MAC in neighbor cache",
        "IP observed only",
    ]
    .iter()
    .enumerate()
    {
        add(
            &mut summary,
            42.0 + i as f32 * 150.0,
            205.0,
            8.0,
            format!("• {label}"),
            (65, 82, 98),
        );
    }
    add(&mut summary, 42.0, 105.0, 8.0, "Scan-range grouping is inferred from the target list, not verified physical topology. A missing response does not prove a device is offline.".into(), (100,112,124));
    add(
        &mut summary,
        42.0,
        88.0,
        8.0,
        "Only scan networks you are authorized to assess.".into(),
        (100, 112, 124),
    );
    pages.push(summary);

    let groups = report_map_groups(devices, targets);
    let mut map_pages: Vec<PdfPage> = Vec::new();
    if groups.is_empty() {
        let mut page = Vec::new();
        add(
            &mut page,
            36.0,
            555.0,
            9.0,
            "WITN  /  SCAN TOPOLOGY LISTING".into(),
            (8, 127, 140),
        );
        add(
            &mut page,
            36.0,
            528.0,
            19.0,
            "Scan-range inventory map".into(),
            (20, 39, 55),
        );
        add(
            &mut page,
            42.0,
            460.0,
            10.0,
            "No devices were discovered in this scan.".into(),
            (90, 108, 124),
        );
        map_pages.push(page);
    } else {
        for (range, members) in groups {
            for (chunk_index, chunk) in members.chunks(32).enumerate() {
                let mut page = Vec::new();
                add(
                    &mut page,
                    36.0,
                    555.0,
                    9.0,
                    "WITN  /  SCAN TOPOLOGY LISTING".into(),
                    (8, 127, 140),
                );
                add(
                    &mut page,
                    36.0,
                    528.0,
                    19.0,
                    "Scan-range inventory map".into(),
                    (20, 39, 55),
                );
                add(&mut page, 36.0, 510.0, 8.0, "CIDR grouping is inferred from supplied targets; it is not verified physical or Layer-2 topology.".into(), (90,108,124));
                add(
                    &mut page,
                    36.0,
                    480.0,
                    10.0,
                    format!(
                        "{range}  ·  {} HOST{}  ·  SECTION {}",
                        members.len(),
                        if members.len() == 1 { "" } else { "S" },
                        chunk_index + 1
                    ),
                    (8, 127, 140),
                );
                let y = 452.0;
                for (col_index, device) in chunk.iter().enumerate() {
                    let col = col_index % 4;
                    let row = col_index / 4;
                    let x = 42.0 + col as f32 * 195.0;
                    let row_y = y - row as f32 * 43.0;
                    let hostname = device.hostname.as_deref().unwrap_or("Unknown device");
                    let evidence = if !device.open_ports.is_empty() {
                        "TCP response"
                    } else if device.icmp_response_ms.is_some() {
                        "ICMP reply"
                    } else if !device.udp_responsive_ports.is_empty() {
                        "DNS / NTP UDP response"
                    } else if device.mac_address.is_some() {
                        "MAC observed"
                    } else {
                        "IP only"
                    };
                    add(
                        &mut page,
                        x,
                        row_y,
                        8.0,
                        format!(
                            "{}  {}",
                            device.ip,
                            hostname.chars().take(22).collect::<String>()
                        ),
                        (30, 48, 64),
                    );
                    add(
                        &mut page,
                        x,
                        row_y - 13.0,
                        7.0,
                        format!(
                            "{}  |  {}",
                            evidence,
                            device.mac_address.as_deref().unwrap_or("MAC unavailable")
                        ),
                        (100, 112, 124),
                    );
                    let ports = if device.open_ports.is_empty() {
                        "No TCP ports".into()
                    } else {
                        format!(
                            "TCP {}",
                            device
                                .open_ports
                                .iter()
                                .map(u16::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    };
                    add(&mut page, x, row_y - 25.0, 7.0, ports, (8, 127, 140));
                }
                add(
                    &mut page,
                    36.0,
                    30.0,
                    7.0,
                    format!(
                        "{} discovered devices  |  Default gateway: {}",
                        devices.len(),
                        gateway
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "Unavailable".into())
                    ),
                    (100, 112, 124),
                );
                map_pages.push(page);
            }
        }
    }
    pages.extend(map_pages);

    let headers = [
        "IP ADDRESS",
        "HOSTNAME",
        "MAC ADDRESS",
        "MANUFACTURER",
        "DEVICE TYPE",
        "TCP PORTS",
        "OS FINGERPRINT",
        "TCP MS",
        "ICMP MS",
        "UDP REPLIES",
    ];
    let widths = [
        75.0_f32, 90.0, 90.0, 80.0, 95.0, 55.0, 110.0, 55.0, 55.0, 55.0,
    ];
    let mut asset_chunks: Vec<Vec<&Device>> = devices
        .chunks(22)
        .map(|chunk| chunk.iter().collect())
        .collect();
    if asset_chunks.is_empty() {
        asset_chunks.push(Vec::new());
    }
    for (page_index, chunk) in asset_chunks.iter().enumerate() {
        let mut page = Vec::new();
        add(
            &mut page,
            36.0,
            555.0,
            9.0,
            "WITN  /  NETWORK ASSET REGISTER".into(),
            (8, 127, 140),
        );
        add(
            &mut page,
            36.0,
            529.0,
            19.0,
            "Network asset inventory".into(),
            (20, 39, 55),
        );
        add(
            &mut page,
            36.0,
            511.0,
            8.0,
            format!(
                "{} devices  |  Page {} of {}",
                devices.len(),
                page_index + 1,
                asset_chunks.len()
            ),
            (90, 108, 124),
        );
        let mut x = 36.0;
        for (i, header) in headers.iter().enumerate() {
            add(&mut page, x, 480.0, 6.5, (*header).into(), (8, 91, 105));
            x += widths[i];
        }
        let mut row_y = 460.0;
        for device in chunk {
            let fields = [
                device.ip.to_string(),
                device
                    .hostname
                    .as_deref()
                    .unwrap_or("Unknown")
                    .chars()
                    .take(22)
                    .collect(),
                device.mac_address.as_deref().unwrap_or("—").to_string(),
                device
                    .manufacturer
                    .as_deref()
                    .unwrap_or("Unknown")
                    .chars()
                    .take(15)
                    .collect(),
                format!(
                    "{} [{}]",
                    device.device_type.as_deref().unwrap_or("Unclassified"),
                    device.device_type_source.as_deref().unwrap_or("unknown")
                )
                .chars()
                .take(25)
                .collect(),
                if device.open_ports.is_empty() {
                    "—".into()
                } else {
                    device
                        .open_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                },
                format!(
                    "{} [{}]",
                    device
                        .os_fingerprint
                        .as_deref()
                        .unwrap_or("Not fingerprinted"),
                    device.os_fingerprint_source.as_deref().unwrap_or("unknown")
                )
                .chars()
                .take(24)
                .collect(),
                device
                    .response_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
                device
                    .icmp_response_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
                device
                    .udp_responsive_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ];
            x = 36.0;
            for (i, field) in fields.iter().enumerate() {
                add(&mut page, x, row_y, 7.0, field.clone(), (35, 52, 67));
                x += widths[i];
            }
            row_y -= 17.0;
        }
        add(&mut page, 36.0, 30.0, 7.0, "Response times are probe observations, not service-health measurements. OS fingerprints are estimates.".into(), (100,112,124));
        pages.push(page);
    }

    let mut objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        String::new(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
    ];
    let mut page_ids = Vec::new();
    for page in pages {
        let page_id = objects.len() + 1;
        let content_id = page_id + 1;
        page_ids.push(format!("{page_id} 0 R"));
        let mut stream = String::new();
        for (x, y, size, text, color) in page {
            stream.push_str(&format!(
                "BT /F1 {size:.1} Tf {} {} {} rg 1 0 0 1 {x:.1} {y:.1} Tm ({}) Tj ET\n",
                color.0 as f32 / 255.0,
                color.1 as f32 / 255.0,
                color.2 as f32 / 255.0,
                pdf_escape(&text)
            ));
        }
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            stream.len(),
            stream
        ));
    }
    objects[1] = format!(
        "<< /Type /Pages /Kids [{}] /Count {} >>",
        page_ids.join(" "),
        page_ids.len()
    );
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, object).as_bytes());
    }
    let xref = pdf.len();
    pdf.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF",
            objects.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

pub fn export_noc_csv(
    devices: &[Device],
    targets: &str,
    gateway: Option<std::net::Ipv4Addr>,
    checked: usize,
    total: usize,
    status: &str,
) -> String {
    let generated = chrono::Utc::now().to_rfc3339();
    let identified = devices
        .iter()
        .filter(|device| device.mac_address.is_some())
        .count();
    let mut output = String::from("Record type,Generated at,Scan status,Targets,Addresses checked,Total addresses,Default gateway,Discovered devices,MAC identified,IP address,Hostname,Hostname source,MAC address,Manufacturer,Device type,Device type source,OS fingerprint source,Open TCP ports,OS fingerprint,OS accuracy percent,Detected services,TCP response ms,ICMP response ms,UDP protocol responses\n");
    let summary = vec![
        "NOC summary".to_string(),
        generated.clone(),
        status.to_string(),
        targets.to_string(),
        checked.to_string(),
        total.to_string(),
        gateway.map(|ip| ip.to_string()).unwrap_or_default(),
        devices.len().to_string(),
        identified.to_string(),
    ];
    let mut summary = summary;
    summary.extend(std::iter::repeat_n(String::new(), 15));
    output.push_str(&csv_row(&summary));
    output.push('\n');
    for device in devices {
        let mut fields = vec![
            "Asset".to_string(),
            generated.clone(),
            status.to_string(),
            targets.to_string(),
            checked.to_string(),
            total.to_string(),
            gateway.map(|ip| ip.to_string()).unwrap_or_default(),
            devices.len().to_string(),
            identified.to_string(),
        ];
        fields.extend(device_csv_fields(device));
        output.push_str(&csv_row(&fields));
        output.push('\n');
    }
    output
}

pub fn export_history_csv(entries: &[HistoryEntry]) -> Result<String, String> {
    let mut output = String::from("Scan ID,Scan date/time,Targets,Duration ms,Scan status,Device count,IP address,Hostname,Hostname source,MAC address,Manufacturer,Device type,Device type source,OS fingerprint source,Open TCP ports,OS fingerprint,OS accuracy percent,Detected services,Probe duration ms,ICMP response ms,UDP protocol responses\n");
    for entry in entries {
        let scanned_at = chrono::DateTime::<chrono::Utc>::from_timestamp(entry.scanned_at, 0)
            .map(|value| value.to_rfc3339())
            .unwrap_or_default();
        let devices = load_devices(entry.id)?;
        if devices.is_empty() {
            let mut fields = vec![
                entry.id.to_string(),
                scanned_at,
                entry.targets.clone(),
                entry.duration_ms.to_string(),
                entry.status.clone(),
                entry.device_count.to_string(),
            ];
            fields.extend(std::iter::repeat_n(String::new(), 15));
            output.push_str(&csv_row(&fields));
            output.push('\n');
        } else {
            for device in devices {
                let mut fields = vec![
                    entry.id.to_string(),
                    scanned_at.clone(),
                    entry.targets.clone(),
                    entry.duration_ms.to_string(),
                    entry.status.clone(),
                    entry.device_count.to_string(),
                ];
                fields.extend(device_csv_fields(&device));
                output.push_str(&csv_row(&fields));
                output.push('\n');
            }
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn device(ip: [u8; 4], ports: Vec<u16>) -> Device {
        Device {
            ip: Ipv4Addr::from(ip),
            hostname: None,
            hostname_source: None,
            mac_address: None,
            manufacturer: None,
            open_ports: ports,
            response_ms: None,
            icmp_response_ms: None,
            udp_responsive_ports: Vec::new(),
            os_fingerprint: None,
            os_fingerprint_source: None,
            os_accuracy: None,
            device_type: None,
            device_type_source: None,
            services: Vec::new(),
        }
    }

    #[test]
    fn csv_export_quotes_fields_and_preserves_commas() {
        let value = csv_row(&[
            "host,with,commas".into(),
            "say \"hello\"".into(),
            "plain".into(),
        ]);
        assert_eq!(value, "\"host,with,commas\",\"say \"\"hello\"\"\",plain");
    }

    #[test]
    fn csv_export_neutralizes_spreadsheet_formulas() {
        assert_eq!(csv_field("=CMD()"), "'=CMD()");
        assert_eq!(csv_field("+1+1"), "'+1+1");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
    }

    #[test]
    fn inventory_csv_includes_header_for_empty_inventory() {
        let csv = export_inventory_csv(&[]);
        assert!(csv.starts_with("IP address,Hostname,"));
        assert_eq!(csv.lines().count(), 1);
    }

    #[test]
    fn history_entry_stores_scan_metadata() {
        let entry = HistoryEntry {
            id: 1,
            scanned_at: 1_700_000_000,
            targets: "192.168.1.0/24".into(),
            duration_ms: 2500,
            device_count: 12,
            status: "Completed".into(),
        };
        assert_eq!(entry.device_count, 12);
        assert!(entry.targets.contains("/24"));
    }

    #[test]
    fn inventory_csv_includes_udp_protocol_responses() {
        let mut item = device([192, 168, 1, 15], vec![]);
        item.udp_responsive_ports = vec![53, 123];
        let csv = export_inventory_csv(&[item]);
        assert!(csv
            .lines()
            .next()
            .unwrap()
            .ends_with("UDP protocol responses"));
        assert!(csv.contains("53; 123"));
    }

    #[test]
    fn inventory_csv_includes_device_classification_and_provenance() {
        let mut item = device([192, 168, 1, 16], vec![445]);
        item.device_type = Some("Windows / SMB host candidate".into());
        item.device_type_source = Some("TCP port heuristic".into());
        item.os_fingerprint = Some("Likely Microsoft Windows".into());
        item.os_fingerprint_source = Some("TCP port heuristic".into());
        let csv = export_inventory_csv(&[item]);
        assert!(csv.lines().next().unwrap().contains("Device type source"));
        assert!(csv.contains("Windows / SMB host candidate"));
        assert!(csv.contains("TCP port heuristic"));
    }

    #[test]
    fn comparison_identifies_added_removed_and_changed_devices() {
        let older = vec![
            device([192, 168, 1, 10], vec![80]),
            device([192, 168, 1, 20], vec![443]),
        ];
        let newer = vec![
            device([192, 168, 1, 10], vec![80, 443]),
            device([192, 168, 1, 30], vec![22]),
        ];
        let result = compare_devices(&older, &newer);
        assert_eq!(result.added.len(), 1);
        assert_eq!(result.added[0].ip, Ipv4Addr::new(192, 168, 1, 30));
        assert_eq!(result.removed.len(), 1);
        assert_eq!(result.removed[0].ip, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(result.changed.len(), 1);
        assert!(result.changed[0]
            .details
            .iter()
            .any(|item| item == "Open TCP ports changed"));
    }

    #[test]
    fn comparison_reports_device_classification_changes() {
        let mut older = device([192, 168, 1, 22], vec![22]);
        older.device_type = Some("Linux / Unix system".into());
        older.device_type_source = Some("Nmap OS fingerprint".into());
        let mut newer = older.clone();
        newer.device_type = Some("Network infrastructure candidate".into());
        newer.device_type_source = Some("MAC vendor".into());
        let result = compare_devices(&[older], &[newer]);
        assert!(result.changed[0]
            .details
            .iter()
            .any(|item| item == "Device classification changed"));
    }

    #[test]
    fn noc_html_has_dedicated_map_and_inventory_pages() {
        let devices = vec![device([192, 168, 1, 10], vec![443])];
        let html = export_noc_html(&devices, "192.168.1.0/24", None, 254, 254, "Completed");
        assert!(html.contains("class=\"map-page page-break\""));
        assert!(html.contains("class=\"inventory-page page-break\""));
        assert!(html.contains("Scan-range inventory map"));
        assert!(html.contains("192.168.1.10"));
        assert!(html.contains("Print / Save as PDF"));
    }

    #[test]
    fn noc_exports_include_device_classification_evidence() {
        let mut item = device([192, 168, 1, 1], vec![22, 443]);
        item.device_type = Some("Network infrastructure candidate".into());
        item.device_type_source = Some("MAC vendor".into());
        let html = export_noc_html(
            &[item.clone()],
            "192.168.1.0/24",
            None,
            254,
            254,
            "Completed",
        );
        assert!(html.contains("Network infrastructure candidate"));
        assert!(html.contains("MAC vendor"));
        let pdf_bytes = export_noc_pdf(&[item], "192.168.1.0/24", None, 254, 254, "Completed");
        let pdf = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf.contains("Network infrastructure"));
    }

    #[test]
    fn noc_pdf_places_map_on_its_own_page() {
        let devices = vec![device([192, 168, 1, 10], vec![443])];
        let pdf = String::from_utf8_lossy(&export_noc_pdf(
            &devices,
            "192.168.1.0/24",
            None,
            254,
            254,
            "Completed",
        ))
        .to_string();
        assert_eq!(pdf.matches("/Type /Page ").count(), 3);
        assert!(pdf.contains("Scan-range inventory map"));
        assert!(pdf.contains("Network asset inventory"));
    }
}
