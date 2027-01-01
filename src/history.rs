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
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .ok_or_else(|| "Could not determine a local data directory.".to_string())?;
    let folder = base.join("WITN");
    std::fs::create_dir_all(&folder).map_err(|e| format!("Could not create WITN data folder: {e}"))?;
    Ok(folder.join("history.db"))
}

fn connect() -> Result<Connection, String> {
    let connection = Connection::open(database_path()?)
        .map_err(|e| format!("Could not open scan history database: {e}"))?;
    connection.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS scans (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             scanned_at INTEGER NOT NULL,
             targets TEXT NOT NULL,
             duration_ms INTEGER NOT NULL,
             device_count INTEGER NOT NULL,
             devices_json TEXT NOT NULL
         );"
    ).map_err(|e| format!("Could not initialize scan history database: {e}"))?;
    let columns = {
        let mut statement = connection.prepare("PRAGMA table_info(scans)")
            .map_err(|e| format!("Could not inspect scan history schema: {e}"))?;
        let rows = statement.query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Could not inspect scan history schema: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Could not inspect scan history column: {e}"))?
    };
    let has_status = columns.iter().any(|name| name == "status");
    if !has_status {
        connection.execute("ALTER TABLE scans ADD COLUMN status TEXT NOT NULL DEFAULT 'Completed'", [])
            .map_err(|e| format!("Could not update scan history schema: {e}"))?;
    }
    Ok(connection)
}

pub fn save_scan(targets: &str, duration_ms: u128, devices: &[Device], status: &str) -> Result<(), String> {
    let connection = connect()?;
    let json = serde_json::to_string(devices).map_err(|e| format!("Could not serialize scan results: {e}"))?;
    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?.as_secs() as i64;
    connection.execute(
        "INSERT INTO scans (scanned_at, targets, duration_ms, device_count, devices_json, status) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![timestamp, targets, duration_ms.min(i64::MAX as u128) as i64, devices.len() as i64, json, status],
    ).map_err(|e| format!("Could not save scan history: {e}"))?;
    Ok(())
}

pub fn delete_scan(id: i64) -> Result<(), String> {
    let connection = connect()?;
    connection.execute("DELETE FROM scans WHERE id = ?1", [id])
        .map_err(|e| format!("Could not delete scan history entry: {e}"))?;
    Ok(())
}

pub fn delete_all_scans() -> Result<usize, String> {
    let connection = connect()?;
    let deleted = connection.execute("DELETE FROM scans", [])
        .map_err(|e| format!("Could not delete scan history: {e}"))?;
    Ok(deleted)
}

pub fn apply_retention(days: u32) -> Result<usize, String> {
    let connection = connect()?;
    let cutoff = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(u64::from(days) * 24 * 60 * 60))
        .ok_or_else(|| "Invalid history retention period.".to_string())?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?
        .as_secs() as i64;
    let deleted = connection.execute("DELETE FROM scans WHERE scanned_at < ?1", [cutoff])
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
    let rows = statement.query_map([], |row| Ok(HistoryEntry {
        id: row.get(0)?, scanned_at: row.get(1)?, targets: row.get(2)?,
        duration_ms: row.get(3)?, device_count: row.get(4)?, status: row.get(5)?,
    })).map_err(|e| format!("Could not read scan history: {e}"))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| format!("Could not read scan history row: {e}"))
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
                if previous.hostname != device.hostname { details.push("Hostname changed".to_string()); }
                if previous.mac_address != device.mac_address { details.push("MAC address changed".to_string()); }
                if previous.manufacturer != device.manufacturer { details.push("Manufacturer changed".to_string()); }
                if previous.open_ports != device.open_ports { details.push("Open TCP ports changed".to_string()); }
                if previous.icmp_response_ms != device.icmp_response_ms { details.push("ICMP response status changed".to_string()); }
                if previous.os_fingerprint != device.os_fingerprint { details.push("OS fingerprint changed".to_string()); }
                if previous.services != device.services { details.push("Detected services changed".to_string()); }
                if !details.is_empty() { comparison.changed.push(DeviceChange { ip: *ip, details }); }
            }
        }
    }
    for (ip, device) in &old {
        if !new.contains_key(ip) { comparison.removed.push((**device).clone()); }
    }
    comparison
}

pub fn load_devices(id: i64) -> Result<Vec<Device>, String> {
    let connection = connect()?;
    let json: String = connection.query_row("SELECT devices_json FROM scans WHERE id = ?1", [id], |row| row.get(0))
        .map_err(|e| format!("Could not load the selected scan: {e}"))?;
    serde_json::from_str(&json).map_err(|e| format!("Saved scan data could not be decoded: {e}"))
}


fn csv_field(value: &str) -> String {
    if value.chars().any(|character| matches!(character, ',' | '"' | '\n' | '\r')) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_row(fields: &[String]) -> String {
    fields.iter().map(|field| csv_field(field)).collect::<Vec<_>>().join(",")
}

fn device_csv_fields(device: &Device) -> Vec<String> {
    vec![
        device.ip.to_string(),
        device.hostname.clone().unwrap_or_default(),
        device.hostname_source.clone().unwrap_or_default(),
        device.mac_address.clone().unwrap_or_default(),
        device.manufacturer.clone().unwrap_or_default(),
        device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join("; "),
        device.os_fingerprint.clone().unwrap_or_default(),
        device.os_accuracy.map(|value| value.to_string()).unwrap_or_default(),
        device.services.join("; "),
        device.response_ms.map(|value| value.to_string()).unwrap_or_default(),
        device.icmp_response_ms.map(|value| value.to_string()).unwrap_or_default(),
    ]
}

pub fn export_inventory_csv(devices: &[Device]) -> String {
    let mut output = String::from("IP address,Hostname,Hostname source,MAC address,Manufacturer,Open TCP ports,OS fingerprint,OS accuracy percent,Detected services,Probe duration ms,ICMP response ms\n");
    for device in devices {
        output.push_str(&csv_row(&device_csv_fields(device)));
        output.push('\n');
    }
    output
}



fn html_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

fn noc_report_lines(
    devices: &[Device], targets: &str, gateway: Option<std::net::Ipv4Addr>,
    checked: usize, total: usize, status: &str,
) -> Vec<String> {
    let identified = devices.iter().filter(|device| device.mac_address.is_some()).count();
    let mut lines = vec![
        "WITN - NETWORK OPERATIONS CENTER".to_string(),
        format!("Generated: {}", chrono::Utc::now().to_rfc3339()),
        format!("Scan status: {status}"),
        format!("Target ranges: {targets}"),
        format!("Addresses checked: {checked} / {total}"),
        format!("Default gateway: {}", gateway.map(|ip| ip.to_string()).unwrap_or_else(|| "Unavailable".into())),
        format!("Discovered devices: {}    MAC identified: {identified}", devices.len()),
        String::new(),
        "NETWORK ASSET INVENTORY".to_string(),
        "IP | Hostname | MAC | Manufacturer | TCP ports | OS | TCP ms | ICMP ms".to_string(),
        "-".repeat(110),
    ];
    for device in devices {
        lines.push(format!(
            "{} | {} | {} | {} | {} | {} | {} | {}",
            device.ip,
            device.hostname.as_deref().unwrap_or("-"),
            device.mac_address.as_deref().unwrap_or("-"),
            device.manufacturer.as_deref().unwrap_or("-"),
            if device.open_ports.is_empty() { "-".into() } else { device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",") },
            device.os_fingerprint.as_deref().unwrap_or("-"),
            device.response_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            device.icmp_response_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
        ));
    }
    if devices.is_empty() { lines.push("No devices were discovered in this scan.".into()); }
    lines
}

pub fn export_noc_html(
    devices: &[Device], targets: &str, gateway: Option<std::net::Ipv4Addr>,
    checked: usize, total: usize, status: &str,
) -> String {
    let generated = chrono::Utc::now().to_rfc3339();
    let identified = devices.iter().filter(|device| device.mac_address.is_some()).count();
    let mut rows = String::new();
    for device in devices {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&device.ip.to_string()),
            html_escape(device.hostname.as_deref().unwrap_or("Unknown")),
            html_escape(device.mac_address.as_deref().unwrap_or("Unavailable")),
            html_escape(device.manufacturer.as_deref().unwrap_or("Unknown")),
            html_escape(&device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
            html_escape(device.os_fingerprint.as_deref().unwrap_or("Not fingerprinted")),
            device.response_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            device.icmp_response_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
        ));
    }
    if rows.is_empty() { rows.push_str("<tr><td colspan=\"8\">No devices were discovered in this scan.</td></tr>"); }
    format!(r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WITN NOC Report</title><style>
:root{{color-scheme:light;--ink:#17212b;--muted:#526273;--line:#d7e0e8;--accent:#087f8c;}}
*{{box-sizing:border-box}}body{{font:14px/1.45 "Segoe UI",Arial,sans-serif;color:var(--ink);margin:32px;background:#f4f7f9}}
main{{max-width:1400px;margin:auto;background:white;padding:32px;border:1px solid var(--line);border-radius:12px}}
header{{border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:24px}}h1{{margin:0;font-size:26px}}.sub{{color:var(--muted);margin-top:6px}}
.metrics{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:22px 0}}
.metric{{border:1px solid var(--line);border-radius:8px;padding:14px}}.metric strong{{display:block;font-size:22px;color:var(--accent)}}
table{{width:100%;border-collapse:collapse;font-size:12px}}th,td{{padding:9px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}}
th{{background:#eaf2f5;color:#263b49;position:sticky;top:0}}.table-wrap{{overflow-x:auto}}footer{{margin-top:24px;color:var(--muted);font-size:11px}}
@media print{{body{{margin:0;background:white}}main{{max-width:none;border:0;border-radius:0;padding:12mm}}.metrics{{break-inside:avoid}}tr{{break-inside:avoid}}thead{{display:table-header-group}}}}
</style></head><body><main><header><h1>WITN | Network Operations Center</h1><div class="sub">Know what's connected. Generated {generated}</div></header>
<div class="metrics"><div class="metric"><strong>{devices}</strong>Discovered devices</div><div class="metric"><strong>{checked} / {total}</strong>Addresses checked</div><div class="metric"><strong>{identified}</strong>MAC identified</div></div>
<p><b>Scan status:</b> {status}<br><b>Target ranges:</b> {targets}<br><b>Default gateway:</b> {gateway}</p>
<h2>Network asset inventory</h2><div class="table-wrap"><table><thead><tr><th>IP address</th><th>Hostname</th><th>MAC address</th><th>Manufacturer</th><th>Open TCP ports</th><th>OS fingerprint</th><th>TCP ms</th><th>ICMP ms</th></tr></thead><tbody>{rows}</tbody></table></div>
<footer>WITN report contains scan observations, not a guarantee of device health or verified physical topology. Only scan networks you are authorized to assess.</footer></main></body></html>"#,
        generated=html_escape(&generated), devices=devices.len(), checked=checked, total=total,
        identified=identified, status=html_escape(status), targets=html_escape(targets),
        gateway=html_escape(&gateway.map(|ip| ip.to_string()).unwrap_or_else(|| "Unavailable".into())),
        rows=rows)
}

fn pdf_escape(value: &str) -> String {
    value.chars().map(|ch| match ch {
        '(' => "\\(".to_string(), ')' => "\\)".to_string(), '\\' => "\\\\".to_string(),
        c if c.is_ascii() && !c.is_control() => c.to_string(),
        _ => "?".to_string(),
    }).collect()
}

pub fn export_noc_pdf(
    devices: &[Device], targets: &str, gateway: Option<std::net::Ipv4Addr>,
    checked: usize, total: usize, status: &str,
) -> Vec<u8> {
    let lines = noc_report_lines(devices, targets, gateway, checked, total, status);
    let pages: Vec<Vec<String>> = lines.chunks(58).map(|chunk| chunk.to_vec()).collect();
    let mut objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        String::new(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
    ];
    let mut page_ids = Vec::new();
    for page_lines in pages {
        let page_id = objects.len() + 1;
        let content_id = page_id + 1;
        page_ids.push(format!("{page_id} 0 R"));
        let mut stream = String::from("BT\n/F1 8 Tf\n42 800 Td\n");
        for (index, line) in page_lines.iter().enumerate() {
            if index == 0 { stream.push_str("/F1 13 Tf\n"); }
            else if index == 8 { stream.push_str("/F1 10 Tf\n"); }
            else if index == 9 { stream.push_str("/F1 7 Tf\n"); }
            else { stream.push_str("/F1 8 Tf\n"); }
            stream.push_str(&format!("({}) Tj\n0 -13 Td\n", pdf_escape(line)));
        }
        stream.push_str("ET");
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"));
        objects.push(format!("<< /Length {} >>\nstream\n{}\nendstream", stream.as_bytes().len(), stream));
    }
    objects[1] = format!("<< /Type /Pages /Kids [{}] /Count {} >>", page_ids.join(" "), page_ids.len());
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, object).as_bytes());
    }
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF", objects.len() + 1).as_bytes());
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
    let identified = devices.iter().filter(|device| device.mac_address.is_some()).count();
    let mut output = String::from("Record type,Generated at,Scan status,Targets,Addresses checked,Total addresses,Default gateway,Discovered devices,MAC identified,IP address,Hostname,Hostname source,MAC address,Manufacturer,Open TCP ports,OS fingerprint,OS accuracy percent,Detected services,TCP response ms,ICMP response ms\n");
    let summary = vec![
        "NOC summary".to_string(), generated.clone(), status.to_string(), targets.to_string(),
        checked.to_string(), total.to_string(), gateway.map(|ip| ip.to_string()).unwrap_or_default(),
        devices.len().to_string(), identified.to_string(),
    ];
    let mut summary = summary;
    summary.extend(std::iter::repeat_n(String::new(), 11));
    output.push_str(&csv_row(&summary));
    output.push('\n');
    for device in devices {
        let mut fields = vec![
            "Asset".to_string(), generated.clone(), status.to_string(), targets.to_string(),
            checked.to_string(), total.to_string(), gateway.map(|ip| ip.to_string()).unwrap_or_default(),
            devices.len().to_string(), identified.to_string(),
        ];
        fields.extend(device_csv_fields(device));
        output.push_str(&csv_row(&fields));
        output.push('\n');
    }
    output
}

pub fn export_history_csv(entries: &[HistoryEntry]) -> Result<String, String> {
    let mut output = String::from("Scan ID,Scan date/time,Targets,Duration ms,Scan status,Device count,IP address,Hostname,Hostname source,MAC address,Manufacturer,Open TCP ports,OS fingerprint,OS accuracy percent,Detected services,Probe duration ms,ICMP response ms\n");
    for entry in entries {
        let scanned_at = chrono::DateTime::<chrono::Utc>::from_timestamp(entry.scanned_at, 0)
            .map(|value| value.to_rfc3339()).unwrap_or_default();
        let devices = load_devices(entry.id)?;
        if devices.is_empty() {
            let mut fields = vec![
                entry.id.to_string(), scanned_at, entry.targets.clone(), entry.duration_ms.to_string(),
                entry.status.clone(), entry.device_count.to_string(),
            ];
            fields.extend(std::iter::repeat_n(String::new(), 11));
            output.push_str(&csv_row(&fields));
            output.push('\n');
        } else {
            for device in devices {
                let mut fields = vec![
                    entry.id.to_string(), scanned_at.clone(), entry.targets.clone(),
                    entry.duration_ms.to_string(), entry.status.clone(), entry.device_count.to_string(),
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
            os_fingerprint: None,
            os_accuracy: None,
            services: Vec::new(),
        }
    }
 
    #[test]
    fn csv_export_quotes_fields_and_preserves_commas() {
        let value = csv_row(&["host,with,commas".into(), "say \"hello\"".into(), "plain".into()]);
        assert_eq!(value, "\"host,with,commas\",\"say \"\"hello\"\"\",plain");
    }

    #[test]
    fn inventory_csv_includes_header_for_empty_inventory() {
        let csv = export_inventory_csv(&[]);
        assert!(csv.starts_with("IP address,Hostname,"));
        assert_eq!(csv.lines().count(), 1);
    }

    #[test]
    fn history_entry_stores_scan_metadata() {
        let entry = HistoryEntry { id: 1, scanned_at: 1_700_000_000, targets: "192.168.1.0/24".into(), duration_ms: 2500, device_count: 12, status: "Completed".into() };
        assert_eq!(entry.device_count, 12);
        assert!(entry.targets.contains("/24"));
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
        assert!(result.changed[0].details.iter().any(|item| item == "Open TCP ports changed"));
    }
}
