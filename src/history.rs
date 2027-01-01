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
    Ok(connection)
}

pub fn save_scan(targets: &str, duration_ms: u128, devices: &[Device]) -> Result<(), String> {
    let connection = connect()?;
    let json = serde_json::to_string(devices).map_err(|e| format!("Could not serialize scan results: {e}"))?;
    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error: {e}"))?.as_secs() as i64;
    connection.execute(
        "INSERT INTO scans (scanned_at, targets, duration_ms, device_count, devices_json) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![timestamp, targets, duration_ms.min(i64::MAX as u128) as i64, devices.len() as i64, json],
    ).map_err(|e| format!("Could not save scan history: {e}"))?;
    Ok(())
}

pub fn list_scans() -> Result<Vec<HistoryEntry>, String> {
    let connection = connect()?;
    let mut statement = connection.prepare(
        "SELECT id, scanned_at, targets, duration_ms, device_count FROM scans ORDER BY scanned_at DESC, id DESC LIMIT 500"
    ).map_err(|e| format!("Could not read scan history: {e}"))?;
    let rows = statement.query_map([], |row| Ok(HistoryEntry {
        id: row.get(0)?, scanned_at: row.get(1)?, targets: row.get(2)?,
        duration_ms: row.get(3)?, device_count: row.get(4)?,
    })).map_err(|e| format!("Could not read scan history: {e}"))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| format!("Could not read scan history row: {e}"))
}

pub fn load_devices(id: i64) -> Result<Vec<Device>, String> {
    let connection = connect()?;
    let json: String = connection.query_row("SELECT devices_json FROM scans WHERE id = ?1", [id], |row| row.get(0))
        .map_err(|e| format!("Could not load the selected scan: {e}"))?;
    serde_json::from_str(&json).map_err(|e| format!("Saved scan data could not be decoded: {e}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn history_entry_stores_scan_metadata() {
        let entry = super::HistoryEntry { id: 1, scanned_at: 1_700_000_000, targets: "192.168.1.0/24".into(), duration_ms: 2500, device_count: 12 };
        assert_eq!(entry.device_count, 12);
        assert!(entry.targets.contains("/24"));
    }
}
