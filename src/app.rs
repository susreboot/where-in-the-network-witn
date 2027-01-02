use crate::{
    credential_store,
    discovery::{self, Device, DiscoveryRequest, ScanEvent},
    scanner,
    snmp_discovery::{self, SnmpNeighbor, SnmpSystemInfo, SnmpV3Credentials},
};
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
        Arc,
    },
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct AppPreferences {
    theme_mode: u8,
    inventory_search: String,
    inventory_port_filter: String,
    inventory_host_filter: String,
    inventory_sort: String,
}

const INVENTORY_SORT_OPTIONS: &[&str] = &[
    "IP address",
    "Hostname",
    "Manufacturer",
    "Device type",
    "Open ports",
    "Response time",
];

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            theme_mode: 0,
            inventory_search: String::new(),
            inventory_port_filter: String::new(),
            inventory_host_filter: "All devices".into(),
            inventory_sort: "IP address".into(),
        }
    }
}

fn preferences_path() -> Option<std::path::PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))?;
    Some(root.join("WITN").join("preferences.json"))
}

fn load_preferences() -> Result<AppPreferences, String> {
    let Some(path) = preferences_path() else {
        return Err("No per-user application-data directory is available.".into());
    };
    if !path.exists() {
        return Ok(AppPreferences::default());
    }
    let contents = std::fs::read_to_string(&path)
        .map_err(|error| format!("Could not read preferences: {error}"))?;
    let mut preferences: AppPreferences = serde_json::from_str(&contents)
        .map_err(|error| format!("Could not parse preferences: {error}"))?;
    preferences.theme_mode = preferences.theme_mode.min(2);
    if !["All devices", "Resolved", "Unresolved", "Open ports"]
        .contains(&preferences.inventory_host_filter.as_str())
    {
        preferences.inventory_host_filter = "All devices".into();
    }
    if !INVENTORY_SORT_OPTIONS.contains(&preferences.inventory_sort.as_str()) {
        preferences.inventory_sort = "IP address".into();
    }
    Ok(preferences)
}

fn save_preferences(preferences: &AppPreferences) -> Result<(), String> {
    let Some(path) = preferences_path() else {
        return Err("No per-user application-data directory is available.".into());
    };
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid preferences path.".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create preferences directory: {error}"))?;
    let contents = serde_json::to_string_pretty(preferences)
        .map_err(|error| format!("Could not serialize preferences: {error}"))?;
    std::fs::write(&path, contents)
        .map_err(|error| format!("Could not write preferences: {error}"))?;
    Ok(())
}

#[cfg(windows)]
fn save_csv_file(default_name: &str, contents: &str) -> Result<Option<std::path::PathBuf>, String> {
    let Some(path) = rfd::FileDialog::new()
        .add_filter("CSV files", &["csv"])
        .set_file_name(default_name)
        .save_file()
    else {
        return Ok(None);
    };
    std::fs::write(&path, contents).map_err(|error| format!("Could not save CSV file: {error}"))?;
    Ok(Some(path))
}

#[cfg(not(windows))]
fn save_csv_file(
    _default_name: &str,
    _contents: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    Err("CSV file dialogs are currently supported on Windows builds.".into())
}

#[cfg(windows)]
fn save_report_file(
    default_name: &str,
    filter_name: &str,
    extension: &str,
    contents: &[u8],
) -> Result<Option<std::path::PathBuf>, String> {
    let Some(path) = rfd::FileDialog::new()
        .add_filter(filter_name, &[extension])
        .set_file_name(default_name)
        .save_file()
    else {
        return Ok(None);
    };
    std::fs::write(&path, contents).map_err(|error| format!("Could not save report: {error}"))?;
    Ok(Some(path))
}

#[cfg(not(windows))]
fn save_report_file(
    _default_name: &str,
    _filter_name: &str,
    _extension: &str,
    _contents: &[u8],
) -> Result<Option<std::path::PathBuf>, String> {
    Err("Report file dialogs are currently supported on Windows builds.".into())
}

fn device_type_label(device: &Device) -> &str {
    if let Some(kind) = device.device_type.as_deref() {
        return kind;
    }
    let manufacturer = device
        .manufacturer
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let os = device
        .os_fingerprint
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let services = device.services.join(" ").to_ascii_lowercase();

    if [
        "cisco",
        "juniper",
        "aruba",
        "fortinet",
        "palo alto",
        "ubiquiti",
        "ruckus",
        "extreme",
        "mikrotik",
        "netgear",
        "zyxel",
        "sonicwall",
        "watchguard",
        "peplink",
    ]
    .iter()
    .any(|vendor| manufacturer.contains(vendor))
    {
        "Network infrastructure"
    } else if os.contains("windows") {
        "Windows system"
    } else if os.contains("linux") || os.contains("unix") || os.contains("freebsd") {
        "Linux / Unix system"
    } else if os.contains("mac os") || os.contains("macos") {
        "Apple system"
    } else if device
        .open_ports
        .iter()
        .any(|port| [515, 631, 9100].contains(port))
        || ["ipp", "printer", "jetdirect"]
            .iter()
            .any(|term| services.contains(term))
    {
        "Printer candidate"
    } else if device
        .open_ports
        .iter()
        .any(|port| [135, 139, 445, 3389].contains(port))
    {
        "Windows / SMB candidate"
    } else {
        "Unclassified"
    }
}

fn device_observation_status(device: &Device) -> &'static str {
    if !device.open_ports.is_empty() {
        "TCP response observed"
    } else if device.icmp_response_ms.is_some() {
        "ICMP response observed"
    } else if !device.udp_responsive_ports.is_empty() {
        "UDP protocol response observed"
    } else if device.mac_address.is_some() {
        "Neighbor-cache observation"
    } else {
        "IP address observed"
    }
}

fn scan_error_guidance(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("limit") || lower.contains("4,096") || lower.contains("16,384") {
        "Reduce the number of target addresses or split the work into smaller authorized ranges."
    } else if lower.contains("port")
        || lower.contains("cidr")
        || lower.contains("ipv4")
        || lower.contains("range")
    {
        "Review the target addresses, CIDR notation, and TCP port values, then try again."
    } else if lower.contains("could not start scanner") {
        "The scan engine could not initialize. Restart WITN and check the local Rust runtime environment."
    } else {
        "Check the target range, workstation routing, firewall rules, and network permissions. A failed probe does not prove a device is offline."
    }
}

static LIGHT_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static NEON_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn bg() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(10, 15, 28)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(242, 246, 250)
    } else {
        egui::Color32::from_rgb(10, 15, 24)
    }
}
fn panel() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(13, 26, 58)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(255, 255, 255)
    } else {
        egui::Color32::from_rgb(17, 25, 38)
    }
}
fn panel_alt() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(15, 31, 67)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(232, 239, 246)
    } else {
        egui::Color32::from_rgb(21, 31, 46)
    }
}
fn border() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(34, 76, 112)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(202, 214, 226)
    } else {
        egui::Color32::from_rgb(39, 53, 72)
    }
}
fn cyan() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(0, 255, 204)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(0, 126, 150)
    } else {
        egui::Color32::from_rgb(43, 210, 224)
    }
}
fn muted() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(151, 174, 205)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(91, 108, 126)
    } else {
        egui::Color32::from_rgb(137, 155, 176)
    }
}
fn white() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(244, 249, 255)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(27, 39, 52)
    } else {
        egui::Color32::from_rgb(232, 240, 248)
    }
}
fn green() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(0, 255, 170)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(20, 126, 86)
    } else {
        egui::Color32::from_rgb(73, 211, 151)
    }
}
fn danger() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(255, 90, 180)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(176, 48, 48)
    } else {
        egui::Color32::from_rgb(255, 139, 130)
    }
}
fn warning() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(184, 125, 255)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(156, 91, 24)
    } else {
        egui::Color32::from_rgb(255, 183, 102)
    }
}
fn success_surface() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(10, 57, 54)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(224, 242, 234)
    } else {
        egui::Color32::from_rgb(25, 76, 62)
    }
}
fn success_border() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(0, 190, 160)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(119, 177, 148)
    } else {
        egui::Color32::from_rgb(48, 150, 111)
    }
}
fn success_text() -> egui::Color32 {
    if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(133, 255, 220)
    } else if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        egui::Color32::from_rgb(15, 91, 61)
    } else {
        egui::Color32::from_rgb(145, 235, 190)
    }
}

fn elide_text(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if max_chars == 0 {
        String::new()
    } else if count <= max_chars {
        value.to_string()
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut out: String = value.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn chars_for_width(width: f32, px_per_char: f32) -> usize {
    ((width / px_per_char.max(1.0)).floor() as usize).max(3)
}

fn topology_card_layout(available_width: f32) -> (f32, usize, f32) {
    let width = available_width.max(1.0);
    let usable = (width - 40.0).max(72.0);
    let gap = 12.0;
    let min_card = 168.0;
    let columns = (((usable + gap) / (min_card + gap)).floor() as usize).max(1);
    let card_width =
        ((usable - gap * columns.saturating_sub(1) as f32) / columns as f32).clamp(72.0, usable);
    (width, columns, card_width)
}

fn metric_column_count(available_width: f32, item_count: usize) -> usize {
    if available_width < 560.0 {
        1
    } else if available_width < 860.0 {
        item_count.min(2)
    } else {
        item_count.max(1)
    }
}

fn pane_width(ui: &egui::Ui) -> f32 {
    ui.available_width()
        .min(ui.max_rect().width())
        .min(ui.clip_rect().width())
        .max(1.0)
}

fn constrain_pane(ui: &mut egui::Ui, width: f32) {
    let width = width.max(1.0);
    ui.set_max_width(width);
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
}

fn page_header(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: &str,
    add_actions: impl FnOnce(&mut egui::Ui),
) {
    if ui.available_width() < 760.0 {
        workspace_heading(ui, title, subtitle);
        ui.add_space(8.0);
        ui.horizontal_wrapped(add_actions);
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_max_width((ui.available_width() - 220.0).max(160.0));
                workspace_heading(ui, title, subtitle);
            });
            ui.with_layout(
                egui::Layout::right_to_left(egui::Align::Center),
                add_actions,
            );
        });
    }
}

fn pane_scroll(ui: &egui::Ui, both: bool, max_height: Option<f32>) -> egui::ScrollArea {
    let mut area = if both {
        egui::ScrollArea::both()
    } else {
        egui::ScrollArea::horizontal()
    };
    area = area
        .auto_shrink([false, max_height.is_none()])
        .max_width(pane_width(ui));
    if let Some(height) = max_height {
        area = area.max_height(height);
    }
    area
}

fn metric_grid(ui: &mut egui::Ui, item_count: usize, mut draw: impl FnMut(&mut egui::Ui, usize)) {
    let columns = metric_column_count(ui.available_width(), item_count);
    if columns <= 1 {
        for index in 0..item_count {
            draw(ui, index);
            if index + 1 < item_count {
                ui.add_space(8.0);
            }
        }
        return;
    }
    ui.columns(columns, |cols| {
        for index in 0..item_count {
            draw(&mut cols[index % columns], index);
        }
    });
}

fn evidence_legend_item(ui: &mut egui::Ui, color: egui::Color32, diamond: bool, label: &str) {
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), egui::FontId::proportional(10.0), color);
    let size = egui::vec2(16.0 + galley.size().x, galley.size().y.max(12.0));
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    let marker = egui::pos2(rect.left() + 6.0, rect.center().y);
    if diamond {
        painter.add(egui::Shape::convex_polygon(
            vec![
                marker + egui::vec2(0.0, -5.0),
                marker + egui::vec2(5.0, 0.0),
                marker + egui::vec2(0.0, 5.0),
                marker + egui::vec2(-5.0, 0.0),
            ],
            color,
            egui::Stroke::NONE,
        ));
    } else {
        painter.circle_filled(marker, 4.0, color);
    }
    painter.galley(
        egui::pos2(rect.left() + 16.0, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
}

fn draw_icon(ui: &mut egui::Ui, kind: u8, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let stroke = egui::Stroke::new(1.7_f32, color);
    match kind {
        0 => {
            painter.circle_stroke(center, 3.0, stroke);
            for offset in [egui::vec2(-6.0, 5.0), egui::vec2(6.0, 5.0)] {
                painter.line_segment([center + egui::vec2(0.0, 3.0), center + offset], stroke);
                painter.circle_stroke(center + offset, 2.0, stroke);
            }
        }
        1 => {
            painter.circle_stroke(center - egui::vec2(2.0, 2.0), 5.0, stroke);
            painter.line_segment(
                [center + egui::vec2(2.0, 2.0), center + egui::vec2(7.0, 7.0)],
                stroke,
            );
        }
        2 => {
            painter.circle_stroke(center, 7.0, stroke);
            painter.line_segment([center, center + egui::vec2(0.0, -4.0)], stroke);
            painter.line_segment([center, center + egui::vec2(4.0, 2.0)], stroke);
        }
        3 => {
            painter.circle_stroke(center, 7.0, stroke);
            painter.line_segment(
                [center - egui::vec2(5.0, 0.0), center + egui::vec2(5.0, 0.0)],
                stroke,
            );
            painter.line_segment(
                [center - egui::vec2(0.0, 5.0), center + egui::vec2(0.0, 5.0)],
                stroke,
            );
        }
        _ => {
            painter.line_segment(
                [center - egui::vec2(4.0, 6.0), center + egui::vec2(6.0, 0.0)],
                stroke,
            );
            painter.line_segment(
                [center + egui::vec2(6.0, 0.0), center - egui::vec2(4.0, 6.0)],
                stroke,
            );
            painter.line_segment(
                [center + egui::vec2(6.0, 0.0), center - egui::vec2(4.0, 6.0)],
                stroke,
            );
            painter.line_segment(
                [center - egui::vec2(4.0, 6.0), center - egui::vec2(4.0, 6.0)],
                stroke,
            );
            painter.line_segment(
                [
                    center - egui::vec2(4.0, -6.0),
                    center + egui::vec2(6.0, 0.0),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + egui::vec2(6.0, 0.0),
                    center - egui::vec2(4.0, -6.0),
                ],
                stroke,
            );
        }
    }
}

pub fn configure_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let light = LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed);
    let neon = NEON_MODE.load(std::sync::atomic::Ordering::Relaxed);
    style.visuals = if light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    style.visuals.panel_fill = bg();
    style.visuals.window_fill = panel();
    style.visuals.extreme_bg_color = if light {
        egui::Color32::from_rgb(226, 234, 242)
    } else {
        egui::Color32::from_rgb(8, 12, 19)
    };
    style.visuals.faint_bg_color = panel_alt();
    style.visuals.override_text_color = Some(white());
    style.visuals.widgets.inactive.fg_stroke.color = white();
    style.visuals.widgets.hovered.fg_stroke.color = white();
    style.visuals.widgets.active.fg_stroke.color = white();
    style.visuals.widgets.noninteractive.bg_fill = panel();
    style.visuals.widgets.noninteractive.fg_stroke.color = muted();
    style.visuals.widgets.inactive.bg_fill = panel_alt();
    style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, border());
    style.visuals.widgets.hovered.bg_fill = if light {
        egui::Color32::from_rgb(218, 237, 244)
    } else if neon {
        egui::Color32::from_rgb(22, 55, 76)
    } else {
        egui::Color32::from_rgb(29, 47, 63)
    };
    style.visuals.widgets.hovered.bg_stroke =
        egui::Stroke::new(if neon { 1.5_f32 } else { 1.0_f32 }, cyan());
    style.visuals.widgets.active.bg_fill = if light {
        egui::Color32::from_rgb(194, 228, 236)
    } else if neon {
        egui::Color32::from_rgb(18, 86, 91)
    } else {
        egui::Color32::from_rgb(25, 64, 76)
    };
    style.visuals.selection.bg_fill = if light {
        egui::Color32::from_rgb(190, 229, 238)
    } else if neon {
        egui::Color32::from_rgb(13, 102, 91)
    } else {
        egui::Color32::from_rgb(20, 104, 119)
    };
    if neon {
        style.visuals.widgets.inactive.bg_stroke =
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(35, 75, 105));
        style.visuals.window_stroke =
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(0, 120, 120));
    }
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 9.0);
    style.wrap_mode = Some(egui::TextWrapMode::Wrap);
    ctx.set_style(style);
}

pub fn window_icon() -> egui::IconData {
    let size = 64;
    let mut rgba = vec![0; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 32.0;
            let dy = y as f32 - 32.0;
            let d = (dx * dx + dy * dy).sqrt();
            if (d > 21.0 && d < 25.0) || ((dx.abs() < 3.0 || dy.abs() < 3.0) && d < 22.0) {
                let i = (y * size + x) * 4;
                rgba[i..i + 4].copy_from_slice(&[43, 210, 224, 255]);
            }
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

#[derive(Default)]
pub struct WitnApp {
    network: String,
    tcp_ports: String,
    tcp_profile: String,
    icmp_enabled: bool,
    udp_enabled: bool,
    devices: Vec<Device>,
    receiver: Option<Receiver<ScanEvent>>,
    scanning: bool,
    scan_cancel: Option<Arc<AtomicBool>>,
    snmp_target: String,
    snmp_username: String,
    snmp_auth_password: String,
    snmp_privacy_password: String,
    snmp_receiver: Option<Receiver<Result<SnmpSystemInfo, String>>>,
    snmp_busy: bool,
    snmp_result: Option<SnmpSystemInfo>,
    snmp_error: Option<String>,
    checked: usize,
    total: usize,
    error: Option<String>,
    selected: Option<Ipv4Addr>,
    completed: bool,
    noc_open: bool,
    settings_open: bool,
    meraki_api_key: String,
    meraki_organization_id: String,
    juniper_mist_api_token: String,
    juniper_mist_org_id: String,
    aruba_central_base_url: String,
    aruba_central_client_id: String,
    aruba_central_client_secret: String,
    aruba_central_customer_id: String,
    settings_notice: Option<String>,
    gateway_checked: bool,
    gateway_ip: Option<Ipv4Addr>,
    theme_mode: u8,
    fingerprint_busy: bool,
    fingerprint_receiver: Option<Receiver<crate::fingerprint::FingerprintEvent>>,
    fingerprint_notice: Option<String>,
    fingerprint_checked: usize,
    fingerprint_total: usize,
    history_open: bool,
    help_open: bool,
    history_entries: Vec<crate::history::HistoryEntry>,
    history_selected: Option<i64>,
    history_devices: Vec<Device>,
    history_compare_a: Option<i64>,
    history_compare_b: Option<i64>,
    history_comparison: Option<crate::history::ScanComparison>,
    history_error: Option<String>,
    history_retention_days: u32,
    confirm_delete_all_history: bool,
    history_notice: Option<String>,
    scan_started: Option<std::time::Instant>,
    inventory_search: String,
    inventory_port_filter: String,
    inventory_host_filter: String,
    inventory_sort: String,
    preferences_loaded: bool,
    last_saved_preferences: Option<AppPreferences>,
}

impl WitnApp {
    fn filtered_inventory(&self) -> Vec<Device> {
        let query = self.inventory_search.trim().to_lowercase();
        let port_filter = self.inventory_port_filter.trim().parse::<u16>().ok();
        let mut devices: Vec<Device> = self
            .devices
            .iter()
            .filter(|device| {
                let searchable = format!(
                    "{} {} {} {} {} {} {} {} {} {} {}",
                    device.ip,
                    device.hostname.as_deref().unwrap_or(""),
                    device.hostname_source.as_deref().unwrap_or(""),
                    device.mac_address.as_deref().unwrap_or(""),
                    device.manufacturer.as_deref().unwrap_or(""),
                    device.device_type.as_deref().unwrap_or(""),
                    device.os_fingerprint.as_deref().unwrap_or(""),
                    device.os_fingerprint_source.as_deref().unwrap_or(""),
                    device.services.join(" "),
                    device
                        .udp_responsive_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    device
                        .open_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .to_lowercase();
                let query_matches = query.is_empty() || searchable.contains(&query);
                let port_matches = port_filter.is_none_or(|port| {
                    (1..=65535).contains(&port) && device.open_ports.contains(&port)
                });
                let host_matches = match self.inventory_host_filter.as_str() {
                    "Resolved" => device.hostname.is_some(),
                    "Unresolved" => device.hostname.is_none(),
                    "Open ports" => !device.open_ports.is_empty(),
                    _ => true,
                };
                query_matches && port_matches && host_matches
            })
            .cloned()
            .collect();
        match self.inventory_sort.as_str() {
            "Hostname" => {
                devices.sort_by_key(|d| d.hostname.as_deref().unwrap_or("").to_lowercase())
            }
            "Manufacturer" => {
                devices.sort_by_key(|d| d.manufacturer.as_deref().unwrap_or("").to_lowercase())
            }
            "Device type" => devices.sort_by_key(|d| device_type_label(d).to_lowercase()),
            "Open ports" => devices.sort_by_key(|d| std::cmp::Reverse(d.open_ports.len())),
            "Response time" => devices.sort_by_key(|device| device.response_ms),
            _ => devices.sort_by_key(|d| d.ip),
        }
        devices
    }

    fn begin_scan(&mut self) {
        let networks = match scanner::parse_networks(&self.network) {
            Ok(networks) => networks,
            Err(message) => {
                self.error = Some(message);
                return;
            }
        };
        let tcp_ports = match scanner::parse_tcp_ports(&self.tcp_ports) {
            Ok(tcp_ports) => tcp_ports,
            Err(message) => {
                self.error = Some(message);
                return;
            }
        };

        let (tx, rx) = mpsc::channel();
        self.devices.clear();
        self.error = None;
        self.checked = 0;
        self.total = scanner::target_count(&networks);
        self.selected = None;
        self.completed = false;
        self.scan_started = Some(std::time::Instant::now());
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_cancel = Some(cancel.clone());
        self.scanning = true;
        self.receiver = Some(rx);
        discovery::DiscoveryEngine::default().start_scan(
            DiscoveryRequest {
                networks,
                tcp_ports,
                icmp_enabled: self.icmp_enabled,
                udp_enabled: self.udp_enabled,
                cancel,
            },
            tx,
        );
    }

    fn cancel_scan(&mut self) {
        if let Some(cancel) = &self.scan_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    fn label_default_gateway(&mut self) {
        let Some(gateway) = self.gateway_ip else {
            return;
        };
        for device in &mut self.devices {
            crate::scanner::classify_default_gateway(device, gateway);
        }
    }

    fn poll_scan(&mut self, ctx: &egui::Context) {
        let Some(receiver) = self.receiver.take() else {
            return;
        };
        let mut keep_receiver = true;
        while let Ok(event) = receiver.try_recv() {
            match event {
                ScanEvent::Progress { checked, total } => {
                    self.checked += checked;
                    self.total = total;
                }
                ScanEvent::DeviceFound(device) => {
                    if let Some(existing) =
                        self.devices.iter_mut().find(|item| item.ip == device.ip)
                    {
                        if device.hostname.is_some() {
                            existing.hostname = device.hostname;
                            existing.hostname_source = device.hostname_source;
                        }
                        if device.mac_address.is_some() {
                            existing.mac_address = device.mac_address;
                            if device.manufacturer.is_some() {
                                existing.manufacturer = device.manufacturer;
                            }
                        }
                        for port in device.open_ports {
                            if !existing.open_ports.contains(&port) {
                                existing.open_ports.push(port);
                            }
                        }
                        existing.open_ports.sort_unstable();
                        for port in device.udp_responsive_ports {
                            if !existing.udp_responsive_ports.contains(&port) {
                                existing.udp_responsive_ports.push(port);
                            }
                        }
                        existing.udp_responsive_ports.sort_unstable();
                        if device.response_ms.is_some() {
                            existing.response_ms = device.response_ms;
                        }
                        if device.icmp_response_ms.is_some() {
                            existing.icmp_response_ms = device.icmp_response_ms;
                        }
                        if device.os_fingerprint.is_some() {
                            existing.os_fingerprint = device.os_fingerprint;
                            existing.os_fingerprint_source = device.os_fingerprint_source;
                            existing.os_accuracy = device.os_accuracy;
                        }
                        if device.device_type.is_some() {
                            existing.device_type = device.device_type;
                            existing.device_type_source = device.device_type_source;
                        }
                        crate::scanner::enrich_device_identity(existing);
                        if let Some(gateway) = self.gateway_ip {
                            crate::scanner::classify_default_gateway(existing, gateway);
                        }
                    } else {
                        let mut device = device;
                        if let Some(gateway) = self.gateway_ip {
                            crate::scanner::classify_default_gateway(&mut device, gateway);
                        }
                        self.devices.push(device);
                    }
                }
                ScanEvent::DeviceUpdated(update) => {
                    if let Some(device) = self
                        .devices
                        .iter_mut()
                        .find(|device| device.ip == update.ip)
                    {
                        if update.mac_address.is_some() {
                            device.mac_address = update.mac_address;
                            if update.manufacturer.is_some() {
                                device.manufacturer = update.manufacturer;
                            }
                        }
                        if device.hostname.is_none() && update.hostname.is_some() {
                            device.hostname = update.hostname;
                            device.hostname_source = update.hostname_source;
                        }
                        crate::scanner::enrich_device_identity(device);
                        if let Some(gateway) = self.gateway_ip {
                            crate::scanner::classify_default_gateway(device, gateway);
                        }
                    } else {
                        // A neighbor-cache entry is evidence that a local host
                        // was seen even when it rejected every checked TCP port.
                        let mut update = update;
                        if let Some(gateway) = self.gateway_ip {
                            crate::scanner::classify_default_gateway(&mut update, gateway);
                        }
                        self.devices.push(update);
                    }
                }
                ScanEvent::Finished => {
                    self.scanning = false;
                    self.scan_cancel = None;
                    self.completed = true;
                    self.label_default_gateway();
                    let duration = self
                        .scan_started
                        .take()
                        .map(|started| started.elapsed().as_millis())
                        .unwrap_or(0);
                    match crate::history::save_scan(
                        &self.network,
                        duration,
                        &self.devices,
                        "Completed",
                    ) {
                        Ok(()) => {
                            self.history_error = None;
                            self.history_entries = crate::history::list_scans().unwrap_or_default();
                        }
                        Err(message) => self.history_error = Some(message),
                    }
                    keep_receiver = false;
                    break;
                }
                ScanEvent::Cancelled => {
                    self.scanning = false;
                    self.scan_cancel = None;
                    self.completed = false;
                    self.label_default_gateway();
                    let duration = self
                        .scan_started
                        .take()
                        .map(|started| started.elapsed().as_millis())
                        .unwrap_or(0);
                    match crate::history::save_scan(
                        &self.network,
                        duration,
                        &self.devices,
                        "Cancelled",
                    ) {
                        Ok(()) => {
                            self.history_error = None;
                            self.history_entries = crate::history::list_scans().unwrap_or_default();
                        }
                        Err(message) => self.history_error = Some(message),
                    }
                    self.error = Some(format!(
                        "Scan cancelled. {} devices retained in the results.",
                        self.devices.len()
                    ));
                    keep_receiver = false;
                    break;
                }
                ScanEvent::Failed(message) => {
                    self.scanning = false;
                    self.scan_cancel = None;
                    self.error = Some(message);
                    keep_receiver = false;
                    break;
                }
            }
        }
        if keep_receiver {
            self.receiver = Some(receiver);
        }
        if self.scanning {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }

    fn begin_fingerprint_scan(&mut self) {
        match scanner::parse_networks(&self.network) {
            Ok(networks) => {
                let (tx, rx) = mpsc::channel();
                self.fingerprint_receiver = Some(rx);
                self.fingerprint_busy = true;
                self.fingerprint_checked = 0;
                self.fingerprint_total = 0;
                self.fingerprint_notice = Some(
                    "Preparing targets for native service fingerprinting.".into(),
                );
                crate::fingerprint::start_scan(networks, tx);
            }
            Err(message) => self.fingerprint_notice = Some(message),
        }
    }

    fn poll_fingerprint(&mut self, ctx: &egui::Context) {
        let Some(receiver) = self.fingerprint_receiver.take() else {
            return;
        };
        let mut keep_receiver = true;
        loop {
            match receiver.try_recv() {
                Ok(crate::fingerprint::FingerprintEvent::Progress { completed, total }) => {
                    self.fingerprint_checked = completed;
                    self.fingerprint_total = total;
                    self.fingerprint_notice = Some(if total == 0 {
                        "No target addresses to fingerprint.".into()
                    } else {
                        format!("Fingerprinting hosts: {completed} of {total} checked.")
                    });
                }
                Ok(crate::fingerprint::FingerprintEvent::Finished(Ok(found))) => {
                    let count = found.len();
                    for incoming in found {
                        if let Some(existing) = self
                            .devices
                            .iter_mut()
                            .find(|device| device.ip == incoming.ip)
                        {
                            if existing.hostname.is_none() && incoming.hostname.is_some() {
                                existing.hostname = incoming.hostname;
                                existing.hostname_source = incoming.hostname_source;
                            }
                            if existing.mac_address.is_none() {
                                existing.mac_address = incoming.mac_address;
                            }
                            if incoming.manufacturer.is_some() {
                                existing.manufacturer = incoming.manufacturer;
                            }
                            if incoming.os_fingerprint.is_some() {
                                existing.os_fingerprint = incoming.os_fingerprint;
                                existing.os_fingerprint_source = incoming.os_fingerprint_source;
                                existing.os_accuracy = incoming.os_accuracy;
                            }
                            if incoming.device_type.is_some() {
                                existing.device_type = incoming.device_type;
                                existing.device_type_source = incoming.device_type_source;
                            }
                            for port in incoming.open_ports {
                                if !existing.open_ports.contains(&port) {
                                    existing.open_ports.push(port);
                                }
                            }
                            existing.open_ports.sort_unstable();
                            for service in incoming.services {
                                if !existing.services.contains(&service) {
                                    existing.services.push(service);
                                }
                            }
                            crate::scanner::enrich_device_identity(existing);
                        } else {
                            self.devices.push(incoming);
                        }
                    }
                    self.label_default_gateway();
                    self.fingerprint_notice = Some(format!(
                        "Native fingerprinting complete. {count} responsive hosts imported or updated."
                    ));
                    if let Err(message) =
                        crate::history::update_latest_scan_devices(&self.devices)
                    {
                        self.history_error = Some(message);
                    } else {
                        self.history_error = None;
                        self.history_entries = crate::history::list_scans().unwrap_or_default();
                    }
                    self.fingerprint_busy = false;
                    keep_receiver = false;
                    break;
                }
                Ok(crate::fingerprint::FingerprintEvent::Finished(Err(error))) => {
                    self.fingerprint_notice = Some(error);
                    self.fingerprint_busy = false;
                    keep_receiver = false;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.fingerprint_notice =
                        Some("Native fingerprinting worker stopped unexpectedly.".into());
                    self.fingerprint_busy = false;
                    keep_receiver = false;
                    break;
                }
            }
        }
        if keep_receiver {
            self.fingerprint_receiver = Some(receiver);
            if self.fingerprint_busy {
                ctx.request_repaint_after(std::time::Duration::from_millis(120));
            }
        }
    }

    fn begin_snmp_probe(&mut self) {
        let credentials = SnmpV3Credentials {
            target: self.snmp_target.trim().to_string(),
            username: self.snmp_username.trim().to_string(),
            authentication_password: self.snmp_auth_password.clone(),
            privacy_password: self.snmp_privacy_password.clone(),
        };
        let (tx, rx) = mpsc::channel();
        self.snmp_result = None;
        self.snmp_error = None;
        self.snmp_busy = true;
        self.snmp_receiver = Some(rx);
        snmp_discovery::start_probe(credentials, tx);
    }

    fn poll_snmp(&mut self, ctx: &egui::Context) {
        let Some(receiver) = self.snmp_receiver.take() else {
            return;
        };
        match receiver.try_recv() {
            Ok(Ok(result)) => {
                self.snmp_result = Some(result);
                self.snmp_busy = false;
            }
            Ok(Err(error)) => {
                self.snmp_error = Some(error);
                self.snmp_busy = false;
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.snmp_receiver = Some(receiver);
                if self.snmp_busy {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.snmp_error = Some("The SNMP discovery worker stopped unexpectedly.".into());
                self.snmp_busy = false;
            }
        }
    }

    fn metric_with_icon(
        ui: &mut egui::Ui,
        icon: u8,
        label: &str,
        value: String,
        note: impl Into<String>,
    ) {
        egui::Frame::new()
            .fill(panel())
            .stroke(egui::Stroke::new(1.0_f32, border()))
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    draw_icon(ui, icon, cyan());
                    ui.label(
                        egui::RichText::new(label.to_uppercase())
                            .size(10.0)
                            .strong()
                            .color(muted()),
                    );
                });
                ui.add_space(7.0);
                ui.label(
                    egui::RichText::new(value)
                        .size(27.0)
                        .strong()
                        .color(white()),
                );
                ui.label(egui::RichText::new(note.into()).size(11.0).color(muted()));
            });
    }

    fn metric(ui: &mut egui::Ui, label: &str, value: String, note: impl Into<String>) {
        egui::Frame::new()
            .fill(panel())
            .stroke(egui::Stroke::new(1.0_f32, border()))
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(label.to_uppercase())
                        .size(10.0)
                        .strong()
                        .color(muted()),
                );
                ui.add_space(7.0);
                ui.label(
                    egui::RichText::new(value)
                        .size(27.0)
                        .strong()
                        .color(white()),
                );
                ui.label(egui::RichText::new(note.into()).size(11.0).color(muted()));
            });
    }

    fn inventory_filters(&mut self, ui: &mut egui::Ui) {
        let stacked = ui.available_width() < 760.0;
        let search_width = if stacked { ui.available_width() } else { 320.0 };
        let draw_search = |ui: &mut egui::Ui, app: &mut Self, width: f32| {
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("SEARCH")
                        .size(9.0)
                        .strong()
                        .color(muted()),
                );
                ui.add_sized(
                    [width, 28.0],
                    egui::TextEdit::singleline(&mut app.inventory_search)
                        .hint_text("IP, hostname, MAC, vendor, device type, OS..."),
                );
            });
        };
        if stacked {
            draw_search(ui, self, search_width);
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("TCP PORT")
                            .size(9.0)
                            .strong()
                            .color(muted()),
                    );
                    ui.add_sized(
                        [92.0, 28.0],
                        egui::TextEdit::singleline(&mut self.inventory_port_filter)
                            .hint_text("e.g. 443"),
                    );
                });
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("DEVICE FILTER")
                            .size(9.0)
                            .strong()
                            .color(muted()),
                    );
                    egui::ComboBox::from_id_salt("inventory_host_filter")
                        .width(145.0)
                        .selected_text(&self.inventory_host_filter)
                        .show_ui(ui, |ui| {
                            for option in ["All devices", "Resolved", "Unresolved", "Open ports"] {
                                ui.selectable_value(
                                    &mut self.inventory_host_filter,
                                    option.to_string(),
                                    option,
                                );
                            }
                        });
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("SORT BY")
                            .size(9.0)
                            .strong()
                            .color(muted()),
                    );
                    egui::ComboBox::from_id_salt("inventory_sort")
                        .width(145.0)
                        .selected_text(&self.inventory_sort)
                        .show_ui(ui, |ui| {
                            for option in INVENTORY_SORT_OPTIONS {
                                ui.selectable_value(
                                    &mut self.inventory_sort,
                                    (*option).to_string(),
                                    *option,
                                );
                            }
                        });
                });
                ui.vertical(|ui| {
                    ui.add_space(14.0);
                    if ui
                        .add_sized([64.0, 28.0], egui::Button::new("Clear"))
                        .clicked()
                    {
                        self.inventory_search.clear();
                        self.inventory_port_filter.clear();
                        self.inventory_host_filter = "All devices".into();
                        self.inventory_sort = "IP address".into();
                    }
                });
            });
        } else {
            ui.horizontal(|ui| {
                draw_search(ui, self, search_width);
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("TCP PORT")
                            .size(9.0)
                            .strong()
                            .color(muted()),
                    );
                    ui.add_sized(
                        [92.0, 28.0],
                        egui::TextEdit::singleline(&mut self.inventory_port_filter)
                            .hint_text("e.g. 443"),
                    );
                });
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("DEVICE FILTER")
                            .size(9.0)
                            .strong()
                            .color(muted()),
                    );
                    egui::ComboBox::from_id_salt("inventory_host_filter")
                        .width(145.0)
                        .selected_text(&self.inventory_host_filter)
                        .show_ui(ui, |ui| {
                            for option in ["All devices", "Resolved", "Unresolved", "Open ports"] {
                                ui.selectable_value(
                                    &mut self.inventory_host_filter,
                                    option.to_string(),
                                    option,
                                );
                            }
                        });
                });
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("SORT BY")
                            .size(9.0)
                            .strong()
                            .color(muted()),
                    );
                    egui::ComboBox::from_id_salt("inventory_sort")
                        .width(145.0)
                        .selected_text(&self.inventory_sort)
                        .show_ui(ui, |ui| {
                            for option in INVENTORY_SORT_OPTIONS {
                                ui.selectable_value(
                                    &mut self.inventory_sort,
                                    (*option).to_string(),
                                    *option,
                                );
                            }
                        });
                });
                ui.vertical(|ui| {
                    ui.add_space(14.0);
                    if ui
                        .add_sized([64.0, 28.0], egui::Button::new("Clear"))
                        .clicked()
                    {
                        self.inventory_search.clear();
                        self.inventory_port_filter.clear();
                        self.inventory_host_filter = "All devices".into();
                        self.inventory_sort = "IP address".into();
                    }
                });
            });
        }
    }
}

fn workspace_heading(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    let width = pane_width(ui);
    ui.set_max_width(width);
    ui.vertical(|ui| {
        ui.set_max_width(width);
        ui.add(
            egui::Label::new(
                egui::RichText::new(title)
                    .size(if width < 420.0 { 20.0 } else { 24.0 })
                    .strong()
                    .color(white()),
            )
            .wrap(),
        );
        ui.add_space(3.0);
        ui.add(egui::Label::new(egui::RichText::new(subtitle).size(12.0).color(muted())).wrap());
    });
}

fn detect_default_gateway() -> Option<Ipv4Addr> {
    // Windows route print exposes the active IPv4 default route. Select the
    // lowest-metric default route rather than assuming that the gateway is .1.
    let output = std::process::Command::new("route")
        .args(["print", "-4"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
                return None;
            }
            let gateway = fields[2].parse::<Ipv4Addr>().ok()?;
            let metric = fields[4].parse::<u32>().ok()?;
            Some((metric, gateway))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

fn draw_discovered_topology(
    ui: &mut egui::Ui,
    devices: &[Device],
    network_input: &str,
    gateway_ip: Option<Ipv4Addr>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new("SCAN-RANGE INVENTORY MAP")
                .size(11.0)
                .strong()
                .color(cyan()),
        );
        ui.label(
            egui::RichText::new(format!("{} devices", devices.len()))
                .size(10.0)
                .color(muted()),
        );
    });
    if let Some(gateway) = gateway_ip {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("DEFAULT GATEWAY")
                    .size(10.0)
                    .strong()
                    .color(muted()),
            );
            ui.label(
                egui::RichText::new(gateway.to_string())
                    .size(18.0)
                    .strong()
                    .monospace()
                    .color(warning()),
            );
        });
    } else {
        ui.label(
            egui::RichText::new("Default gateway not detected from the active IPv4 routing table.")
                .size(10.0)
                .color(muted()),
        );
    }
    ui.label(egui::RichText::new("Devices are arranged by the CIDR ranges used for this scan. Group membership is inferred from the target range, not a discovered network link.")
        .size(10.0).color(muted()));
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new("EVIDENCE")
                .size(9.0)
                .strong()
                .color(muted()),
        );
        evidence_legend_item(ui, green(), false, "TCP port responded");
        evidence_legend_item(ui, warning(), false, "ICMP echo replied");
        evidence_legend_item(
            ui,
            egui::Color32::from_rgb(170, 120, 230),
            false,
            "DNS / NTP UDP response",
        );
        evidence_legend_item(ui, cyan(), false, "MAC in neighbor cache");
        evidence_legend_item(ui, muted(), false, "IP observed only");
        evidence_legend_item(ui, warning(), true, "Default gateway from routing table");
    });
    ui.add_space(12.0);
    if devices.is_empty() {
        let (rect, _) =
            ui.allocate_exact_size(egui::vec2(pane_width(ui), 100.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::same(10), panel_alt());
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Run a network scan to discover devices",
            egui::FontId::proportional(13.0),
            muted(),
        );
        return;
    }

    let mut groups: Vec<(String, Vec<&Device>)> = Vec::new();
    let mut assigned = std::collections::HashSet::new();
    if let Ok(networks) = scanner::parse_networks(network_input) {
        for network in networks {
            let members: Vec<&Device> = devices
                .iter()
                .filter(|device| network.contains(&device.ip) && assigned.insert(device.ip))
                .collect();
            if !members.is_empty() {
                groups.push((network.to_string(), members));
            }
        }
    }
    let remaining: Vec<&Device> = devices
        .iter()
        .filter(|device| !assigned.contains(&device.ip))
        .collect();
    if !remaining.is_empty() {
        groups.push(("Other discovered devices".to_string(), remaining));
    }
    if groups.is_empty() {
        groups.push(("Discovered devices".to_string(), devices.iter().collect()));
    }

    let (width, columns, card_width) = topology_card_layout(pane_width(ui));
    let card_height = 104.0_f32;
    let group_gap = 14.0_f32;
    let mut total_height = 8.0_f32;
    let mut layouts = Vec::new();
    for (label, members) in groups {
        let rows = members.len().div_ceil(columns);
        let height = 42.0 + rows as f32 * (card_height + 10.0) + 12.0;
        layouts.push((label, members, total_height, height));
        total_height += height + group_gap;
    }

    let (canvas, _) = ui.allocate_exact_size(egui::vec2(width, total_height), egui::Sense::hover());
    let painter = ui.painter_at(canvas);
    painter.rect_filled(canvas, egui::CornerRadius::same(12), bg());

    for (label, members, top, group_height) in layouts {
        let group_rect = egui::Rect::from_min_size(
            egui::pos2(canvas.left() + 8.0, canvas.top() + top),
            egui::vec2(width - 16.0, group_height - 6.0),
        );
        painter.rect_filled(group_rect, egui::CornerRadius::same(10), panel());
        painter.rect_stroke(
            group_rect,
            egui::CornerRadius::same(10),
            egui::Stroke::new(1.0_f32, border()),
            egui::StrokeKind::Inside,
        );

        let header = egui::Rect::from_min_size(
            group_rect.min + egui::vec2(12.0, 9.0),
            egui::vec2((group_rect.width() - 24.0).max(40.0), 24.0),
        );
        painter.rect_filled(
            egui::Rect::from_center_size(
                header.left_center() + egui::vec2(5.0, 0.0),
                egui::vec2(8.0, 8.0),
            ),
            egui::CornerRadius::same(1),
            muted(),
        );
        let host_count = format!(
            "{} HOST{}",
            members.len(),
            if members.len() == 1 { "" } else { "S" }
        );
        let range_label = elide_text(
            &format!("SCAN RANGE · {label}"),
            chars_for_width((header.width() - 78.0).max(48.0), 6.4),
        );
        painter.text(
            header.left_center() + egui::vec2(17.0, 0.0),
            egui::Align2::LEFT_CENTER,
            range_label,
            egui::FontId::proportional(11.5),
            white(),
        );
        painter.text(
            header.right_center(),
            egui::Align2::RIGHT_CENTER,
            host_count,
            egui::FontId::proportional(9.5),
            cyan(),
        );

        for (index, device) in members.iter().enumerate() {
            let col = index % columns;
            let row = index / columns;
            let x = group_rect.left() + 12.0 + col as f32 * (card_width + 12.0);
            let y = group_rect.top() + 42.0 + row as f32 * (card_height + 10.0);
            let node =
                egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(card_width, card_height));
            painter.rect_filled(node, egui::CornerRadius::same(8), panel_alt());
            let is_gateway = gateway_ip == Some(device.ip);
            painter.rect_stroke(
                node,
                egui::CornerRadius::same(8),
                egui::Stroke::new(1.0_f32, if is_gateway { warning() } else { border() }),
                egui::StrokeKind::Inside,
            );
            let evidence_color = if !device.open_ports.is_empty() {
                green()
            } else if device.icmp_response_ms.is_some() {
                warning()
            } else if !device.udp_responsive_ports.is_empty() {
                egui::Color32::from_rgb(170, 120, 230)
            } else if device.mac_address.is_some() {
                cyan()
            } else {
                muted()
            };
            painter.rect_filled(
                egui::Rect::from_min_max(
                    node.left_top(),
                    egui::pos2(node.left() + 3.0, node.bottom()),
                ),
                egui::CornerRadius {
                    nw: 8,
                    sw: 8,
                    ne: 0,
                    se: 0,
                },
                evidence_color,
            );
            let card_painter = painter.with_clip_rect(node.intersect(canvas));
            let show_icon = card_width >= 148.0;
            if show_icon {
                let icon_center = node.right_top() + egui::vec2(-18.0, 18.0);
                card_painter.circle_stroke(
                    icon_center,
                    6.0,
                    egui::Stroke::new(1.4_f32, evidence_color),
                );
                card_painter.circle_filled(icon_center, 2.0, evidence_color);
                card_painter.line_segment(
                    [
                        icon_center + egui::vec2(-9.0, 0.0),
                        icon_center + egui::vec2(-6.0, 0.0),
                    ],
                    egui::Stroke::new(1.2_f32, evidence_color),
                );
                card_painter.line_segment(
                    [
                        icon_center + egui::vec2(6.0, 0.0),
                        icon_center + egui::vec2(9.0, 0.0),
                    ],
                    egui::Stroke::new(1.2_f32, evidence_color),
                );
            }

            let hostname = device
                .hostname
                .as_deref()
                .filter(|name| !name.trim().is_empty());
            let title = if let Some(name) = hostname {
                name
            } else if is_gateway {
                "Router"
            } else {
                device.device_type.as_deref().unwrap_or("Unknown device")
            };
            let text_width = (card_width - if show_icon { 40.0 } else { 24.0 }).max(36.0);
            card_painter.text(
                node.left_top() + egui::vec2(12.0, 10.0),
                egui::Align2::LEFT_TOP,
                elide_text(title, chars_for_width(text_width, 7.0)),
                egui::FontId::proportional(12.0),
                white(),
            );
            card_painter.text(
                node.left_top() + egui::vec2(12.0, 31.0),
                egui::Align2::LEFT_TOP,
                elide_text(&device.ip.to_string(), chars_for_width(text_width, 6.4)),
                egui::FontId::monospace(10.5),
                cyan(),
            );

            let identity = device
                .mac_address
                .as_deref()
                .or(device.manufacturer.as_deref())
                .unwrap_or("Identity unavailable");

            if device.open_ports.is_empty() {
                card_painter.text(
                    node.left_top() + egui::vec2(12.0, 56.0),
                    egui::Align2::LEFT_TOP,
                    elide_text(
                        "No open TCP ports detected",
                        chars_for_width((card_width - 24.0).max(36.0), 5.2),
                    ),
                    egui::FontId::proportional(9.0),
                    muted(),
                );
                card_painter.text(
                    node.left_bottom() + egui::vec2(12.0, -8.0),
                    egui::Align2::LEFT_BOTTOM,
                    elide_text(
                        identity,
                        chars_for_width((card_width - 24.0).max(36.0), 5.2),
                    ),
                    egui::FontId::proportional(9.0),
                    muted(),
                );
            } else {
                let mut port_x = node.left() + 12.0;
                let port_y = node.top() + 56.0;
                let mut drawn_ports = 0usize;
                for port in &device.open_ports {
                    let label = port.to_string();
                    let pill_width = 30.0_f32.max(label.len() as f32 * 7.0 + 12.0);
                    if port_x + pill_width > node.right() - 8.0 {
                        break;
                    }
                    let pill = egui::Rect::from_min_size(
                        egui::pos2(port_x, port_y),
                        egui::vec2(pill_width, 18.0),
                    );
                    card_painter.rect_filled(pill, egui::CornerRadius::same(5), success_surface());
                    card_painter.rect_stroke(
                        pill,
                        egui::CornerRadius::same(5),
                        egui::Stroke::new(1.0_f32, success_border()),
                        egui::StrokeKind::Inside,
                    );
                    card_painter.text(
                        pill.center(),
                        egui::Align2::CENTER_CENTER,
                        label,
                        egui::FontId::monospace(9.0),
                        success_text(),
                    );
                    port_x += pill_width + 5.0;
                    drawn_ports += 1;
                }
                let hidden_ports = device.open_ports.len().saturating_sub(drawn_ports);
                let more_label = if hidden_ports > 0 {
                    format!("+{hidden_ports} more")
                } else {
                    String::new()
                };
                let identity_width = if hidden_ports > 0 {
                    (card_width - 78.0).max(36.0)
                } else {
                    (card_width - 24.0).max(36.0)
                };
                card_painter.text(
                    node.left_bottom() + egui::vec2(12.0, -8.0),
                    egui::Align2::LEFT_BOTTOM,
                    elide_text(identity, chars_for_width(identity_width, 5.2)),
                    egui::FontId::proportional(9.0),
                    muted(),
                );
                if hidden_ports > 0 {
                    card_painter.text(
                        node.right_bottom() + egui::vec2(-9.0, -8.0),
                        egui::Align2::RIGHT_BOTTOM,
                        more_label,
                        egui::FontId::proportional(8.0),
                        success_text(),
                    );
                }
            }
        }
    }
}

fn lldp_local_port<'a>(info: &'a SnmpSystemInfo, neighbor: &'a SnmpNeighbor) -> &'a str {
    info.interfaces
        .iter()
        .find(|interface| interface.index.to_string() == neighbor.local_port)
        .map(|interface| interface.description.as_str())
        .filter(|description| !description.is_empty())
        .unwrap_or(neighbor.local_port.as_str())
}

fn draw_lldp_neighbor_card(
    painter: &egui::Painter,
    node_rect: egui::Rect,
    neighbor: &SnmpNeighbor,
) {
    painter.rect_filled(node_rect, egui::CornerRadius::same(8), panel_alt());
    painter.rect_stroke(
        node_rect,
        egui::CornerRadius::same(8),
        egui::Stroke::new(1.0_f32, border()),
        egui::StrokeKind::Inside,
    );
    let name = if neighbor.remote_system.is_empty() {
        "Unnamed neighbor"
    } else {
        neighbor.remote_system.as_str()
    };
    painter.text(
        node_rect.center() - egui::vec2(0.0, 9.0),
        egui::Align2::CENTER_CENTER,
        elide_text(
            name,
            chars_for_width((node_rect.width() - 16.0).max(36.0), 6.4),
        ),
        egui::FontId::proportional(11.0),
        white(),
    );
    painter.text(
        node_rect.center() + egui::vec2(0.0, 11.0),
        egui::Align2::CENTER_CENTER,
        elide_text(
            &format!(
                "Remote port: {}",
                if neighbor.remote_port.is_empty() {
                    "Unknown"
                } else {
                    neighbor.remote_port.as_str()
                }
            ),
            chars_for_width((node_rect.width() - 16.0).max(36.0), 5.2),
        ),
        egui::FontId::proportional(9.0),
        muted(),
    );
}

fn draw_lldp_topology(ui: &mut egui::Ui, info: &SnmpSystemInfo) {
    ui.label(
        egui::RichText::new("DEVICE-REPORTED LLDP NEIGHBORHOOD")
            .size(10.0)
            .strong()
            .color(cyan()),
    );
    ui.label(egui::RichText::new("Each line represents an LLDP neighbor reported by the queried device. It is not proof of a reciprocal or independently verified link.")
        .size(10.0).color(muted()));

    let width = pane_width(ui);
    let stacked = width < 620.0;
    let visible_count = info.neighbors.len().min(8);
    let height = if stacked {
        96.0 + visible_count.max(1) as f32 * 74.0
            + if info.neighbors.len() > visible_count {
                22.0
            } else {
                12.0
            }
    } else {
        (width * 0.48).clamp(280.0, 340.0)
    };
    let (canvas, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter_at(canvas);
    painter.rect_filled(canvas, egui::CornerRadius::same(10), bg());

    let root_name = if info.system_name.is_empty() {
        "Discovered device"
    } else {
        info.system_name.as_str()
    };
    let root_width = if stacked {
        (width - 24.0).clamp(120.0, 280.0)
    } else {
        (width * 0.34).clamp(140.0, 210.0)
    };
    let root_rect = if stacked {
        egui::Rect::from_center_size(
            egui::pos2(canvas.center().x, canvas.top() + 46.0),
            egui::vec2(root_width, 66.0),
        )
    } else {
        egui::Rect::from_center_size(canvas.center(), egui::vec2(root_width, 66.0))
    };
    painter.rect_filled(
        root_rect,
        egui::CornerRadius::same(9),
        egui::Color32::from_rgb(20, 65, 78),
    );
    painter.rect_stroke(
        root_rect,
        egui::CornerRadius::same(9),
        egui::Stroke::new(1.5_f32, cyan()),
        egui::StrokeKind::Inside,
    );
    painter.text(
        root_rect.center() - egui::vec2(0.0, 10.0),
        egui::Align2::CENTER_CENTER,
        elide_text(
            root_name,
            chars_for_width((root_rect.width() - 16.0).max(36.0), 7.0),
        ),
        egui::FontId::proportional(13.0),
        white(),
    );
    painter.text(
        root_rect.center() + egui::vec2(0.0, 12.0),
        egui::Align2::CENTER_CENTER,
        elide_text(
            &info.target,
            chars_for_width((root_rect.width() - 16.0).max(36.0), 6.4),
        ),
        egui::FontId::monospace(10.0),
        cyan(),
    );

    if info.neighbors.is_empty() {
        let message_origin = if stacked {
            egui::pos2(canvas.center().x, root_rect.bottom() + 28.0)
        } else {
            canvas.center() + egui::vec2(0.0, 76.0)
        };
        painter.text(
            message_origin,
            egui::Align2::CENTER_CENTER,
            elide_text(
                "No LLDP neighbors were returned by this device",
                chars_for_width((width - 24.0).max(48.0), 6.4),
            ),
            egui::FontId::proportional(12.0),
            muted(),
        );
        painter.text(
            message_origin + egui::vec2(0.0, 22.0),
            egui::Align2::CENTER_CENTER,
            elide_text(
                "Enable LLDP and permit the LLDP-MIB in the SNMPv3 view to discover links",
                chars_for_width((width - 24.0).max(48.0), 5.4),
            ),
            egui::FontId::proportional(10.0),
            muted(),
        );
        return;
    }

    if stacked {
        let card_width = (width - 24.0).max(120.0);
        for (index, neighbor) in info.neighbors.iter().take(visible_count).enumerate() {
            let node_rect = egui::Rect::from_min_size(
                egui::pos2(
                    canvas.left() + 12.0,
                    canvas.top() + 92.0 + index as f32 * 74.0,
                ),
                egui::vec2(card_width, 62.0),
            );
            painter.line_segment(
                [
                    egui::pos2(root_rect.center().x, root_rect.bottom()),
                    egui::pos2(node_rect.center().x, node_rect.top()),
                ],
                egui::Stroke::new(1.6_f32, egui::Color32::from_rgb(43, 145, 163)),
            );
            painter.text(
                egui::pos2(node_rect.left() + 8.0, node_rect.top() - 8.0),
                egui::Align2::LEFT_BOTTOM,
                elide_text(
                    &format!("Local: {}", lldp_local_port(info, neighbor)),
                    chars_for_width((card_width - 16.0).max(36.0), 5.2),
                ),
                egui::FontId::proportional(9.0),
                muted(),
            );
            draw_lldp_neighbor_card(&painter, node_rect, neighbor);
        }
    } else {
        let center = canvas.center();
        let node_width = (width * 0.26).clamp(118.0, 172.0);
        let node_height = 62.0;
        let radius_x = ((width - node_width) * 0.5 - 12.0).max(48.0);
        let radius_y = ((height - node_height) * 0.5 - 18.0).clamp(70.0, 120.0);
        let mut nodes = Vec::new();
        for (index, neighbor) in info.neighbors.iter().take(visible_count).enumerate() {
            let angle = std::f32::consts::TAU * index as f32 / visible_count as f32
                - std::f32::consts::FRAC_PI_2;
            let position = center + egui::vec2(angle.cos() * radius_x, angle.sin() * radius_y);
            nodes.push((
                neighbor,
                egui::Rect::from_center_size(position, egui::vec2(node_width, node_height)),
            ));
        }
        for (neighbor, node_rect) in &nodes {
            painter.line_segment(
                [center, node_rect.center()],
                egui::Stroke::new(1.6_f32, egui::Color32::from_rgb(43, 145, 163)),
            );
            let midpoint = center.lerp(node_rect.center(), 0.52);
            painter.text(
                midpoint + egui::vec2(0.0, -9.0),
                egui::Align2::CENTER_CENTER,
                elide_text(
                    &format!("Local: {}", lldp_local_port(info, neighbor)),
                    chars_for_width(96.0, 5.2),
                ),
                egui::FontId::proportional(9.0),
                muted(),
            );
        }
        for (neighbor, node_rect) in nodes {
            draw_lldp_neighbor_card(&painter, node_rect, neighbor);
        }
    }
    if info.neighbors.len() > visible_count {
        painter.text(
            egui::pos2(canvas.right() - 12.0, canvas.bottom() - 12.0),
            egui::Align2::RIGHT_BOTTOM,
            format!(
                "+ {} additional neighbors not drawn",
                info.neighbors.len() - visible_count
            ),
            egui::FontId::proportional(10.0),
            muted(),
        );
    }
}

impl WitnApp {
    fn help_pair(
        ui: &mut egui::Ui,
        left_title: &str,
        left_items: &[(&str, &str)],
        right_title: &str,
        right_items: &[(&str, &str)],
    ) {
        if ui.available_width() < 760.0 {
            Self::help_section(ui, left_title, left_items);
            ui.add_space(12.0);
            Self::help_section(ui, right_title, right_items);
        } else {
            ui.columns(2, |columns| {
                Self::help_section(&mut columns[0], left_title, left_items);
                Self::help_section(&mut columns[1], right_title, right_items);
            });
        }
    }

    fn help_section(ui: &mut egui::Ui, title: &str, items: &[(&str, &str)]) {
        egui::Frame::new()
            .fill(panel())
            .stroke(egui::Stroke::new(1.0_f32, border()))
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(14.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new(title).size(13.0).strong().color(cyan()));
                ui.add_space(8.0);
                for (heading, description) in items {
                    ui.label(
                        egui::RichText::new(*heading)
                            .size(11.0)
                            .strong()
                            .color(white()),
                    );
                    ui.label(egui::RichText::new(*description).size(11.0).color(muted()));
                    ui.add_space(8.0);
                }
            });
    }
}

impl eframe::App for WitnApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.history_retention_days == 0 {
            self.history_retention_days = 90;
        }
        let shortcuts = ctx.input(|input| {
            input.modifiers.ctrl
                && [
                    egui::Key::Num1,
                    egui::Key::Num2,
                    egui::Key::Num3,
                    egui::Key::Num4,
                    egui::Key::Num5,
                ]
                .iter()
                .any(|key| input.key_pressed(*key))
        });
        if shortcuts {
            let destination = ctx.input(|input| {
                if input.key_pressed(egui::Key::Num1) {
                    1
                } else if input.key_pressed(egui::Key::Num2) {
                    2
                } else if input.key_pressed(egui::Key::Num3) {
                    3
                } else if input.key_pressed(egui::Key::Num4) {
                    4
                } else {
                    5
                }
            });
            self.noc_open = destination == 2;
            self.history_open = destination == 3;
            self.help_open = destination == 4;
            self.settings_open = destination == 5;
            if destination == 3 {
                self.history_error = None;
                match crate::history::list_scans() {
                    Ok(entries) => self.history_entries = entries,
                    Err(message) => self.history_error = Some(message),
                }
            }
        }
        if !self.preferences_loaded {
            match load_preferences() {
                Ok(preferences) => {
                    self.theme_mode = preferences.theme_mode;
                    self.inventory_search = preferences.inventory_search.clone();
                    self.inventory_port_filter = preferences.inventory_port_filter.clone();
                    self.inventory_host_filter = preferences.inventory_host_filter.clone();
                    self.inventory_sort = preferences.inventory_sort.clone();
                    self.last_saved_preferences = Some(preferences);
                }
                Err(message) => self.settings_notice = Some(message),
            }
            self.preferences_loaded = true;
        }
        LIGHT_MODE.store(self.theme_mode == 1, std::sync::atomic::Ordering::Relaxed);
        NEON_MODE.store(self.theme_mode == 2, std::sync::atomic::Ordering::Relaxed);
        configure_style(ctx);
        self.poll_scan(ctx);
        self.poll_fingerprint(ctx);
        self.poll_snmp(ctx);
        if !self.gateway_checked {
            self.gateway_ip = detect_default_gateway();
            self.gateway_checked = true;
        }

        egui::TopBottomPanel::top("topbar")
            .frame(
                egui::Frame::new()
                    .fill(panel())
                    .inner_margin(egui::Margin::symmetric(24, 15))
                    .stroke(egui::Stroke::new(1.0_f32, border())),
            )
            .show(ctx, |ui| {
                let compact = ctx.screen_rect().width() < 1100.0;
                ui.horizontal_wrapped(|ui| {
                    draw_icon(ui, 0, cyan());
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("WITN")
                                .size(20.0)
                                .strong()
                                .color(white()),
                        );
                        ui.label(
                            egui::RichText::new("WHERE IN THE NETWORK")
                                .size(9.0)
                                .strong()
                                .color(muted()),
                        );
                    });
                    ui.add_space(18.0);
                    ui.separator();
                    let theme_label = match self.theme_mode {
                        1 => "Theme: Light",
                        2 => "Theme: Neon Cyber",
                        _ => "Theme: Dark",
                    };
                    if ui.button(theme_label).clicked() {
                        self.theme_mode = (self.theme_mode + 1) % 3;
                        LIGHT_MODE
                            .store(self.theme_mode == 1, std::sync::atomic::Ordering::Relaxed);
                        NEON_MODE.store(self.theme_mode == 2, std::sync::atomic::Ordering::Relaxed);
                        configure_style(ctx);
                    }
                    if !compact {
                        ui.label(
                            egui::RichText::new("NETWORK DISCOVERY")
                                .size(11.0)
                                .strong()
                                .color(muted()),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "v{}  /  PREVIEW",
                                env!("CARGO_PKG_VERSION")
                            ))
                            .size(10.0)
                            .color(muted()),
                        );
                        ui.label(
                            egui::RichText::new("LOCAL SCAN ENGINE")
                                .size(10.0)
                                .strong()
                                .color(green()),
                        );
                    }
                });
                if compact {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new("NETWORK DISCOVERY")
                                .size(11.0)
                                .strong()
                                .color(muted()),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "v{}  /  PREVIEW",
                                env!("CARGO_PKG_VERSION")
                            ))
                            .size(10.0)
                            .color(muted()),
                        );
                        ui.label(
                            egui::RichText::new("LOCAL SCAN ENGINE")
                                .size(10.0)
                                .strong()
                                .color(green()),
                        );
                    });
                }
            });

        egui::SidePanel::left("sidebar")
            .default_width(if ctx.screen_rect().width() < 900.0 {
                156.0
            } else {
                205.0
            })
            .width_range(140.0..=250.0)
            .resizable(true)
            .frame(
                egui::Frame::new()
                    .fill(if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) {
                        panel()
                    } else if NEON_MODE.load(std::sync::atomic::Ordering::Relaxed) {
                        egui::Color32::from_rgb(7, 13, 30)
                    } else {
                        egui::Color32::from_rgb(12, 19, 29)
                    })
                    .inner_margin(egui::Margin::same(18)),
            )
            .show(ctx, |ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new("WORKSPACE")
                        .size(10.0)
                        .strong()
                        .color(muted()),
                );
                ui.add_space(12.0);
                if ui
                    .selectable_label(
                        !self.noc_open && !self.history_open && !self.help_open,
                        egui::RichText::new("Overview").size(13.0).strong().color(
                            if !self.noc_open && !self.history_open && !self.help_open {
                                cyan()
                            } else {
                                white()
                            },
                        ),
                    )
                    .clicked()
                {
                    self.noc_open = false;
                    self.history_open = false;
                    self.help_open = false;
                }
                ui.add_space(10.0);
                if ui
                    .selectable_label(
                        self.noc_open,
                        egui::RichText::new("NOC")
                            .size(13.0)
                            .strong()
                            .color(if self.noc_open { cyan() } else { white() }),
                    )
                    .clicked()
                {
                    self.noc_open = true;
                    self.history_open = false;
                    self.help_open = false;
                }
                ui.add_space(10.0);
                if ui
                    .selectable_label(
                        self.history_open,
                        egui::RichText::new("Scan history")
                            .size(13.0)
                            .color(if self.history_open { cyan() } else { white() }),
                    )
                    .clicked()
                {
                    self.history_open = true;
                    self.noc_open = false;
                    self.help_open = false;
                    self.history_error = None;
                    match crate::history::list_scans() {
                        Ok(entries) => self.history_entries = entries,
                        Err(message) => self.history_error = Some(message),
                    }
                }
                ui.add_space(10.0);
                if ui
                    .selectable_label(
                        self.help_open,
                        egui::RichText::new("Help / About")
                            .size(13.0)
                            .color(if self.help_open { cyan() } else { white() }),
                    )
                    .clicked()
                {
                    self.help_open = true;
                    self.noc_open = false;
                    self.history_open = false;
                }
                ui.add_space(10.0);
                if ui
                    .selectable_label(
                        self.settings_open,
                        egui::RichText::new("Settings")
                            .size(13.0)
                            .color(if self.settings_open { cyan() } else { white() }),
                    )
                    .clicked()
                {
                    self.settings_open = !self.settings_open;
                }
                ui.add_space(24.0);
                ui.separator();
                ui.add_space(14.0);
                ui.label(
                    egui::RichText::new("SHORTCUTS")
                        .size(10.0)
                        .strong()
                        .color(muted()),
                );
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("Ctrl+1  Overview")
                        .size(10.0)
                        .color(muted()),
                );
                ui.label(egui::RichText::new("Ctrl+2  NOC").size(10.0).color(muted()));
                ui.label(
                    egui::RichText::new("Ctrl+3  Scan history")
                        .size(10.0)
                        .color(muted()),
                );
                ui.label(
                    egui::RichText::new("Ctrl+4  Help / About")
                        .size(10.0)
                        .color(muted()),
                );
                ui.label(
                    egui::RichText::new("Ctrl+5  Settings")
                        .size(10.0)
                        .color(muted()),
                );
                ui.add_space(16.0);
                ui.label(
                    egui::RichText::new("ABOUT WITN")
                        .size(10.0)
                        .strong()
                        .color(muted()),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("A clearer view of what's connected to your network.")
                        .size(12.0)
                        .color(muted()),
                );
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.label(
                        egui::RichText::new("KNOW WHAT'S CONNECTED.")
                            .size(9.0)
                            .strong()
                            .color(cyan()),
                    );
                    ui.label(
                        egui::RichText::new("WITN  |  OPEN SOURCE")
                            .size(9.0)
                            .color(muted()),
                    );
                });
            });

        egui::CentralPanel::default().frame(egui::Frame::new().fill(bg())
            .inner_margin(egui::Margin::symmetric(18, 16))).show(ctx, |ui| {
            if self.theme_mode == 2 {
                let painter = ui.painter();
                let clip = ui.clip_rect();
                let grid = egui::Color32::from_rgba_unmultiplied(0, 255, 204, 11);
                let spacing = 32.0;
                let mut x = clip.left();
                while x <= clip.right() {
                    painter.line_segment([egui::pos2(x, clip.top()), egui::pos2(x, clip.bottom())], egui::Stroke::new(0.5_f32, grid));
                    x += spacing;
                }
                let mut y = clip.top();
                while y <= clip.bottom() {
                    painter.line_segment([egui::pos2(clip.left(), y), egui::pos2(clip.right(), y)], egui::Stroke::new(0.5_f32, grid));
                    y += spacing;
                }
            }
            let pane = ui.available_width().max(1.0);
            constrain_pane(ui, pane);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_width(pane)
                .show(ui, |ui| {
            ui.set_width(pane);
            constrain_pane(ui, pane);
            if self.help_open {
                workspace_heading(ui, "Help / About", "A practical guide to WITN discovery, results, and common issues.");
                ui.add_space(16.0);
                egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                    .corner_radius(egui::CornerRadius::same(10)).inner_margin(18.0).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new("WITN").size(28.0).strong().color(cyan()));
                            ui.vertical(|ui| {
                                ui.label(egui::RichText::new("Where in the Network").size(17.0).strong().color(white()));
                                ui.label(egui::RichText::new(format!("Version {}  |  Preview", env!("CARGO_PKG_VERSION"))).size(11.0).color(muted()));
                                ui.label(egui::RichText::new("Know what's connected.").size(12.0).color(muted()));
                            });
                        });
                        ui.add_space(8.0);
                        ui.label("WITN is a local-first network discovery utility. It helps operators collect and review basic device observations from IPv4 networks they are authorized to assess.");
                        ui.hyperlink_to("WITN source code on GitHub", "https://github.com/susreboot/where-in-the-network-witn");
                    });
                ui.add_space(12.0);
                Self::help_pair(
                    ui,
                    "Getting started",
                    &[
                        ("1. Enter targets", "Use IPv4 addresses or CIDR ranges. Multiple ranges can be separated by a comma, semicolon, or new line."),
                        ("2. Choose TCP ports", "Leave the port field blank to use the built-in common-port set, or enter a comma/space-separated list of ports."),
                        ("3. Run a scan", "Start discovery and watch progress. Cancel stops outstanding native TCP probes and retains devices already found."),
                        ("4. Review results", "Search, filter, sort, select a device for details, copy observations, or export the current inventory to CSV."),
                    ],
                    "Understanding results",
                    &[
                        ("Unknown hostname", "A name may be unavailable when reverse DNS and the Windows NetBIOS fallback return no result. A MAC address does not reveal a computer name."),
                        ("MAC and manufacturer", "MAC addresses usually come from the local neighbor cache and may be unavailable across routed networks. Manufacturer matching uses a limited built-in OUI list."),
                        ("Open ports", "A listed port accepted a TCP connection during the scan. No listed ports does not prove a host is offline or unused."),
                        ("Topology", "Subnet groupings organize scan results; they are not verified physical links. LLDP neighborhood data is shown only when the queried device exposes it."),
                    ],
                );
                ui.add_space(12.0);
                Self::help_pair(
                    ui,
                    "Troubleshooting",
                    &[
                        ("No devices found", "Confirm the target CIDR, local routing, firewall rules, and selected TCP ports. Network ACLs and host firewalls may block probes. Try a known reachable address and an expected listening port."),
                        ("Native fingerprinting returns limited results", "Only services that respond to the supported protocol probes can be identified. OS-family labels are based on application banners and protocol responses, not raw TCP/IP stack fingerprinting."),
                        ("SNMPv3 times out", "Verify the target IP, UDP/161 reachability, username, SHA-256 authentication, AES-128 privacy, and device-side SNMPv3 permissions. Use a least-privilege read-only account."),
                    ],
                    "History and exports",
                    &[
                        ("Scan history", "History is stored locally at %LOCALAPPDATA%\\WITN\\history.db for the current Windows user. It is not synchronized by WITN."),
                        ("CSV export", "Use the export button and choose a writable destination in the Save dialog. If saving fails, check folder permissions, available disk space, and whether the destination file is open or locked."),
                        ("Cancelled scans", "A cancelled native scan keeps the observations collected so far and records the scan status as Cancelled."),
                    ],
                );
                ui.add_space(12.0);
                egui::Frame::new().fill(panel_alt()).stroke(egui::Stroke::new(1.0_f32, border()))
                    .corner_radius(egui::CornerRadius::same(10)).inner_margin(14.0).show(ui, |ui| {
                        ui.label(egui::RichText::new("AUTHORIZED USE").size(10.0).strong().color(warning()));
                        ui.label("Only scan networks and address ranges you own or are explicitly authorized to assess. WITN performs limited, read-only discovery checks; it does not bypass segmentation, exploit systems, or prove that an unresponsive address is unused.");
                    });
            } else if self.history_open {
                page_header(ui, "Scan history", "Review previous scans saved on this computer.", |ui| {
                    if ui.button("Export history CSV").clicked() {
                        match crate::history::export_history_csv(&self.history_entries) {
                            Ok(contents) => match save_csv_file("witn-scan-history.csv", &contents) {
                                Ok(Some(path)) => { ui.colored_label(green(), format!("Saved: {}", path.display())); }
                                Ok(None) => {}
                                Err(message) => self.history_error = Some(message),
                            },
                            Err(message) => self.history_error = Some(message),
                        }
                    }
                    if ui.button("Refresh").clicked() {
                        match crate::history::list_scans() {
                            Ok(entries) => { self.history_entries = entries; self.history_error = None; }
                            Err(message) => self.history_error = Some(message),
                        }
                    }
                });
                ui.add_space(16.0);
                ui.horizontal_wrapped(|ui| {
                    let database_size = crate::history::database_size_bytes().unwrap_or(0);
                    let size_label = if database_size >= 1024 * 1024 {
                        format!("{:.1} MB", database_size as f64 / (1024.0 * 1024.0))
                    } else {
                        format!("{:.0} KB", database_size as f64 / 1024.0)
                    };
                    ui.label(egui::RichText::new(format!("{} saved scans  ·  Database: {}", self.history_entries.len(), size_label)).size(10.0).color(muted()));
                    ui.separator();
                    ui.label(egui::RichText::new("RETENTION").size(9.0).strong().color(muted()));
                    egui::ComboBox::from_id_salt("history_retention_days")
                        .selected_text(if self.history_retention_days == 0 { "Unlimited".to_string() } else { format!("{} days", self.history_retention_days) })
                        .show_ui(ui, |ui| {
                            for (days, label) in [(30_u32, "30 days"), (90, "90 days"), (180, "180 days"), (0, "Unlimited")] {
                                ui.selectable_value(&mut self.history_retention_days, days, label);
                            }
                        });
                    if ui.button("Apply retention").clicked() {
                        match if self.history_retention_days == 0 { Ok(0) } else { crate::history::apply_retention(self.history_retention_days) } {
                            Ok(deleted) => {
                                self.history_error = None;
                                self.history_entries = crate::history::list_scans().unwrap_or_default();
                                self.history_selected = None;
                                self.history_devices.clear();
                                self.history_compare_a = None;
                                self.history_compare_b = None;
                                self.history_comparison = None;
                                self.history_notice = Some(if self.history_retention_days == 0 { "Unlimited retention selected. No historical scans were deleted.".to_string() } else { format!("Retention applied. {deleted} historical scans deleted.") });
                            }
                            Err(message) => self.history_error = Some(message),
                        }
                    }
                    if self.confirm_delete_all_history {
                        ui.colored_label(danger(), "Permanently delete every saved scan? This cannot be undone.");
                        if ui.button("Confirm delete all").clicked() {
                            match crate::history::delete_all_scans() {
                                Ok(deleted) => {
                                    self.history_entries.clear();
                                    self.history_devices.clear();
                                    self.history_selected = None;
                                    self.history_compare_a = None;
                                    self.history_compare_b = None;
                                    self.history_comparison = None;
                                    self.confirm_delete_all_history = false;
                                    self.history_error = None;
                                    self.history_notice = Some(format!("{deleted} historical scans deleted."));
                                }
                                Err(message) => self.history_error = Some(message),
                            }
                        }
                        if ui.button("Keep history").clicked() { self.confirm_delete_all_history = false; }
                    } else if ui.button("Delete all history").clicked() {
                        self.confirm_delete_all_history = true;
                    }
                });
                ui.add_space(14.0);
                if let Some(message) = &self.history_error {
                    ui.colored_label(danger(), message);
                }
                if let Some(message) = &self.history_notice {
                    ui.colored_label(green(), message);
                }
                egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                    .corner_radius(egui::CornerRadius::same(10)).inner_margin(12.0).show(ui, |ui| {
                        if self.history_entries.is_empty() {
                            ui.label(egui::RichText::new("No saved scans yet. Complete a scan to create your first history entry.").color(muted()));
                        } else {
                            let entries = self.history_entries.clone();
                            pane_scroll(ui, false, None).show(ui, |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            egui::Grid::new("scan_history_list").striped(true).min_col_width(96.0).spacing([18.0, 10.0]).show(ui, |ui| {
                                for heading in ["DATE / TIME", "TARGETS", "DURATION", "DEVICES", "STATUS", "OPEN", "COMPARE A", "COMPARE B", "DELETE"] {
                                    ui.label(egui::RichText::new(heading).size(9.0).strong().color(muted()));
                                }
                                ui.end_row();
                                for entry in entries {
                                    ui.label(chrono::DateTime::<chrono::Utc>::from_timestamp(entry.scanned_at, 0).map(|value| value.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_else(|| "Unknown date".to_string()));
                                    ui.label(entry.targets.replace("\n", ", "));
                                    ui.label(format!("{:.1}s", entry.duration_ms as f64 / 1000.0));
                                    ui.label(entry.device_count.to_string());
                                    ui.label(egui::RichText::new(&entry.status).color(if entry.status == "Cancelled" { warning() } else { green() }));
                                    if ui.button(if self.history_selected == Some(entry.id) { "Opened" } else { "Open" }).clicked() {
                                        match crate::history::load_devices(entry.id) {
                                            Ok(devices) => {
                                                self.history_selected = Some(entry.id);
                                                self.history_devices = devices;
                                                self.history_error = None;
                                            }
                                            Err(message) => self.history_error = Some(message),
                                        }
                                    }
                                    if ui.button(if self.history_compare_a == Some(entry.id) { "A selected" } else { "Set A" }).clicked() {
                                        self.history_compare_a = Some(entry.id);
                                        self.history_comparison = None;
                                    }
                                    if ui.button(if self.history_compare_b == Some(entry.id) { "B selected" } else { "Set B" }).clicked() {
                                        self.history_compare_b = Some(entry.id);
                                        self.history_comparison = None;
                                    }
                                    if ui.button("Delete").clicked() {
                                        match crate::history::delete_scan(entry.id) {
                                            Ok(()) => {
                                                self.history_entries = crate::history::list_scans().unwrap_or_default();
                                                if self.history_selected == Some(entry.id) {
                                                    self.history_selected = None;
                                                    self.history_devices.clear();
                                                }
                                                if self.history_compare_a == Some(entry.id) { self.history_compare_a = None; }
                                                if self.history_compare_b == Some(entry.id) { self.history_compare_b = None; }
                                                self.history_comparison = None;
                                                self.history_error = None;
                                            }
                                            Err(message) => self.history_error = Some(message),
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                            });
                        }
                    });
                if let (Some(a), Some(b)) = (self.history_compare_a, self.history_compare_b) {
                    if a == b {
                        ui.colored_label(warning(), "Choose two different scans to compare.");
                    } else {
                        if self.history_comparison.is_none() {
                            match (crate::history::load_devices(a), crate::history::load_devices(b)) {
                                (Ok(older), Ok(newer)) => self.history_comparison = Some(crate::history::compare_devices(&older, &newer)),
                                (Err(message), _) | (_, Err(message)) => self.history_error = Some(message),
                            }
                        }
                        if let Some(comparison) = &self.history_comparison {
                            ui.add_space(16.0);
                            ui.label(egui::RichText::new(format!("SCAN COMPARISON — #{} → #{}", a, b)).size(13.0).strong().color(cyan()));
                            metric_grid(ui, 3, |ui, index| match index {
                                0 => Self::metric(ui, "Added", comparison.added.len().to_string(), "Present in B, not A"),
                                1 => Self::metric(ui, "Removed", comparison.removed.len().to_string(), "Present in A, not B"),
                                _ => Self::metric(ui, "Changed", comparison.changed.len().to_string(), "Same IP, changed observations"),
                            });
                            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                                .corner_radius(egui::CornerRadius::same(10)).inner_margin(12.0).show(ui, |ui| {
                                    if comparison.added.is_empty() && comparison.removed.is_empty() && comparison.changed.is_empty() {
                                        ui.label(egui::RichText::new("No differences found between these saved scans.").color(muted()));
                                    }
                                    for device in &comparison.added {
                                        ui.colored_label(green(), format!("ADDED  {}  {}", device.ip, device.hostname.as_deref().unwrap_or("Unknown")));
                                    }
                                    for device in &comparison.removed {
                                        ui.colored_label(danger(), format!("REMOVED  {}  {}", device.ip, device.hostname.as_deref().unwrap_or("Unknown")));
                                    }
                                    for change in &comparison.changed {
                                        ui.label(format!("CHANGED  {}  {}", change.ip, change.details.join(", ")));
                                    }
                                });
                        }
                    }
                }
                if let Some(id) = self.history_selected {
                    ui.add_space(16.0);
                    ui.label(egui::RichText::new(format!("SAVED SCAN #{} — {} DEVICES", id, self.history_devices.len())).size(10.0).strong().color(cyan()));
                    egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                        .corner_radius(egui::CornerRadius::same(10)).inner_margin(12.0).show(ui, |ui| {
                            pane_scroll(ui, false, Some(300.0)).show(ui, |ui| {
                                egui::Grid::new("historical_scan_devices").striped(true).spacing([16.0, 8.0]).show(ui, |ui| {
                                    for heading in ["IP ADDRESS", "HOSTNAME", "MAC ADDRESS", "MANUFACTURER", "DEVICE TYPE", "TYPE SOURCE", "OPEN TCP PORTS", "UDP RESPONSES", "OS FINGERPRINT", "OS SOURCE"] {
                                        ui.label(egui::RichText::new(heading).size(9.0).strong().color(muted()));
                                    }
                                    ui.end_row();
                                    for device in &self.history_devices {
                                        ui.label(device.ip.to_string());
                                        ui.label(device.hostname.as_deref().unwrap_or("Unknown"));
                                        ui.label(device.mac_address.as_deref().unwrap_or("Unavailable"));
                                        ui.label(device.manufacturer.as_deref().unwrap_or("Unknown"));
                                        ui.label(device.device_type.as_deref().unwrap_or("Unclassified"));
                                        ui.label(device.device_type_source.as_deref().unwrap_or("-"));
                                        ui.label(if device.open_ports.is_empty() { "-".into() } else { device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") });
                                        ui.label(if device.udp_responsive_ports.is_empty() { "-".into() } else { device.udp_responsive_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") });
                                        ui.label(device.os_fingerprint.as_deref().unwrap_or("Not fingerprinted"));
                                        ui.label(device.os_fingerprint_source.as_deref().unwrap_or("-"));
                                        ui.end_row();
                                    }
                                });
                            });
                        });
                }
            } else if self.noc_open {
                page_header(ui, "Network Operations Center", "A live operational view of discovered network assets.", |ui| {
                    let status = if self.scanning { "In progress" } else if self.completed { "Completed" } else { "Awaiting scan" };
                    if ui.button("Export CSV").clicked() {
                        let contents = crate::history::export_noc_csv(&self.devices, &self.network, self.gateway_ip, self.checked, self.total, status);
                        match save_csv_file("witn-noc-report.csv", &contents) {
                            Ok(Some(path)) => self.settings_notice = Some(format!("NOC CSV exported to {}", path.display())),
                            Ok(None) => {},
                            Err(message) => self.error = Some(message),
                        }
                    }
                    if ui.button("Export HTML").clicked() {
                        let contents = crate::history::export_noc_html(&self.devices, &self.network, self.gateway_ip, self.checked, self.total, status);
                        match save_report_file("witn-noc-report.html", "HTML report", "html", contents.as_bytes()) {
                            Ok(Some(path)) => self.settings_notice = Some(format!("NOC HTML report exported to {}", path.display())),
                            Ok(None) => {},
                            Err(message) => self.error = Some(message),
                        }
                    }
                    if ui.button("Export PDF").clicked() {
                        let contents = crate::history::export_noc_pdf(&self.devices, &self.network, self.gateway_ip, self.checked, self.total, status);
                        match save_report_file("witn-noc-report.pdf", "PDF report", "pdf", &contents) {
                            Ok(Some(path)) => self.settings_notice = Some(format!("NOC PDF report exported to {}", path.display())),
                            Ok(None) => {},
                            Err(message) => self.error = Some(message),
                        }
                    }
                    ui.label(egui::RichText::new(if self.scanning { "SCAN IN PROGRESS" } else if self.completed { "SCAN COMPLETE" } else { "AWAITING SCAN" })
                        .size(10.0).strong().color(if self.scanning { cyan() } else { green() }));
                });
                if let Some(notice) = &self.settings_notice {
                    ui.label(egui::RichText::new(notice).size(10.5).color(green()));
                }
                ui.add_space(18.0);
                let identified = self.devices.iter().filter(|device| device.mac_address.is_some()).count();
                metric_grid(ui, 3, |ui, index| match index {
                    0 => Self::metric_with_icon(ui, 0, "Discovered devices", self.devices.len().to_string(), "Visible to current scan"),
                    1 => Self::metric_with_icon(ui, 2, "Scan progress", format!("{}/{}", self.checked, self.total), "Addresses checked"),
                    _ => Self::metric_with_icon(ui, 3, "MAC identified", identified.to_string(), "Local neighbor-cache matches"),
                });
                ui.add_space(18.0);
                egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                    .corner_radius(egui::CornerRadius::same(12)).inner_margin(18.0).show(ui, |ui| {
                        draw_discovered_topology(ui, &self.devices, &self.network, self.gateway_ip);
                    });
                ui.add_space(18.0);
                ui.horizontal_wrapped(|ui| {
                    draw_icon(ui, 1, cyan());
                    ui.label(egui::RichText::new("NETWORK ASSETS").size(10.0).strong().color(cyan()));
                    ui.label(egui::RichText::new(format!("{} records", self.devices.len())).size(10.0).color(muted()));
                });
                egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                    .corner_radius(egui::CornerRadius::same(10)).inner_margin(12.0).show(ui, |ui| {
                        pane_scroll(ui, false, Some(260.0)).show(ui, |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            egui::Grid::new("noc_device_inventory").striped(true).min_col_width(96.0).spacing([16.0, 8.0]).show(ui, |ui| {
                                for heading in ["IP ADDRESS", "HOSTNAME", "NAME SOURCE", "MAC ADDRESS", "MANUFACTURER", "DEVICE TYPE", "TYPE SOURCE", "OS FINGERPRINT", "OS SOURCE", "OPEN TCP PORTS", "UDP REPLIES", "ICMP", "SERVICE DETAILS"] {
                                    ui.label(egui::RichText::new(heading).size(9.0).strong().color(muted()));
                                }
                                ui.end_row();
                                for device in &self.devices {
                                    ui.label(device.ip.to_string());
                                    ui.label(device.hostname.as_deref().unwrap_or("Unknown"));
                                    ui.label(device.hostname_source.as_deref().unwrap_or("-"));
                                    ui.label(device.mac_address.as_deref().unwrap_or("Unavailable"));
                                    ui.label(device.manufacturer.as_deref().unwrap_or("Unknown"));
                                    ui.label(device.device_type.as_deref().unwrap_or("Unclassified"));
                                    ui.label(device.device_type_source.as_deref().unwrap_or("-"));
                                    ui.label(device.os_fingerprint.as_deref().map(|os| device.os_accuracy.map(|accuracy| format!("{os} ({accuracy}%)")).unwrap_or_else(|| os.to_string())).unwrap_or_else(|| "Not fingerprinted".into()));
                                    ui.label(device.os_fingerprint_source.as_deref().unwrap_or("-"));
                                    ui.label(if device.open_ports.is_empty() { "None detected".to_string() } else {
                                        device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                                    });
                                    ui.label(if device.udp_responsive_ports.is_empty() { "-".into() } else { device.udp_responsive_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") });
                                    ui.label(device.icmp_response_ms.map(|ms| format!("Yes ({ms} ms)")).unwrap_or_else(|| "No reply / not enabled".into()));
                                    ui.label(if device.services.is_empty() { "-".to_string() } else { device.services.join("; ") });
                                    ui.end_row();
                                }
                            });
                        });
                    });
                ui.add_space(10.0);
                ui.label(egui::RichText::new("Topology links currently represent scan-range grouping, not confirmed physical connections. LLDP-based infrastructure links will be layered in as device observations become available.")
                    .size(10.0).color(muted()));
            } else {
            page_header(ui, "Network overview", "Discover devices and understand what's happening on your network.", |ui| {
                if self.scanning {
                    ui.label(egui::RichText::new("SCAN IN PROGRESS").size(10.0).strong().color(cyan()));
                } else {
                    ui.label(egui::RichText::new("READY").size(10.0).strong().color(green()));
                }
            });
            ui.add_space(20.0);

            metric_grid(ui, 3, |ui, index| match index {
                0 => Self::metric(ui, "Devices discovered", self.devices.len().to_string(), "Responding on checked TCP ports"),
                1 => Self::metric(ui, "Addresses checked", self.checked.to_string(), if self.total > 0 { format!("of {}", self.total) } else { "No scan run yet".to_string() }),
                _ => Self::metric(ui, "Scan coverage", if self.total > 0 { format!("{:.0}%", self.checked as f32 / self.total as f32 * 100.0) } else { "-".into() }, "Address checks completed"),
            });
            ui.add_space(18.0);

            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                .corner_radius(egui::CornerRadius::same(12)).inner_margin(18.0).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    draw_icon(ui, 3, cyan());
                    ui.label(egui::RichText::new("Start a network scan").size(15.0).strong());
                });
                ui.label(egui::RichText::new("Enter an IPv4 address or CIDR range you are authorized to scan.")
                    .size(11.0).color(muted()));
                ui.add_space(6.0);
                ui.label(egui::RichText::new("What is CIDR?").size(11.0).strong().color(cyan()));
                ui.label(egui::RichText::new("CIDR uses a slash and number to define how large a network range is. For example, 192.168.1.0/24 scans the local /24 network (254 host addresses). A /32 scans just one IP address. Smaller prefix numbers cover larger networks; WITN currently limits scans to 4,096 addresses.")
                    .size(10.0).color(muted()));
                ui.add_space(10.0);
                ui.add(egui::TextEdit::multiline(&mut self.network)
                    .hint_text("One target per line, e.g. 192.168.1.0/24")
                    .desired_width(pane_width(ui))
                    .desired_rows(3));
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let button = egui::Button::new(
                        egui::RichText::new(if self.scanning { "Scanning..." } else { "Start scan" })
                            .strong().color(egui::Color32::from_rgb(7, 19, 27))
                    ).fill(cyan()).corner_radius(egui::CornerRadius::same(7));
                    if ui.add_enabled(!self.scanning, button).clicked() { self.begin_scan(); }
                    let fingerprint_button = egui::Button::new(egui::RichText::new(if self.fingerprint_busy { "Fingerprinting..." } else { "Fingerprint devices" }).strong())
                        .fill(panel_alt()).stroke(egui::Stroke::new(1.0_f32, cyan()));
                    if ui.add_enabled(!self.fingerprint_busy && !self.scanning, fingerprint_button).clicked() { self.begin_fingerprint_scan(); }
                });
                if self.fingerprint_busy {
                    let fraction = if self.fingerprint_total == 0 {
                        0.0
                    } else {
                        self.fingerprint_checked as f32 / self.fingerprint_total as f32
                    };
                    let progress_text = if self.fingerprint_total == 0 {
                        "Preparing fingerprint scan...".to_string()
                    } else {
                        format!(
                            "Fingerprinting hosts  {} / {}",
                            self.fingerprint_checked, self.fingerprint_total
                        )
                    };
                    ui.add_space(6.0);
                    ui.add(
                        egui::ProgressBar::new(fraction.clamp(0.0, 1.0))
                            .desired_width(pane_width(ui))
                            .text(progress_text)
                            .animate(true),
                    );
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("TCP PROFILE").size(10.0).strong().color(cyan()));
                    let selected_profile = if self.tcp_profile.is_empty() { "Common" } else { self.tcp_profile.as_str() };
                    egui::ComboBox::from_id_salt("tcp_scan_profile")
                        .selected_text(selected_profile)
                        .show_ui(ui, |ui| {
                            for profile in ["Common", "Windows / SMB", "Network infrastructure", "Web services", "Custom"] {
                                if ui.selectable_value(&mut self.tcp_profile, profile.to_string(), profile).clicked() {
                                    if let Some(ports) = scanner::tcp_ports_for_profile(profile) {
                                        self.tcp_ports = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
                                    } else {
                                        self.tcp_ports.clear();
                                    }
                                }
                            }
                        });
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("TCP PORTS").size(10.0).strong().color(cyan()));
                    let port_edit = ui.add(egui::TextEdit::singleline(&mut self.tcp_ports)
                        .hint_text("Common profile ports")
                        .desired_width(pane_width(ui).min(ui.available_width()).max(80.0)));
                    if port_edit.changed() {
                        self.tcp_profile = "Custom".to_string();
                    }
                });
                ui.label(egui::RichText::new("Choose a focused preset or Custom. Custom accepts up to 128 comma/space-separated TCP ports. ARP neighbor-cache discovery remains independent of TCP responses.")
                    .size(10.0).color(muted()));
                ui.checkbox(&mut self.icmp_enabled, "Enable optional ICMP echo discovery");
                ui.label(egui::RichText::new("ICMP sends one bounded ping per target. A reply is recorded separately from TCP; no reply does not mean the device is offline.")
                    .size(10.0).color(muted()));
                ui.checkbox(&mut self.udp_enabled, "Enable optional UDP discovery (DNS 53 / NTP 123)");
                ui.label(egui::RichText::new("Sends one small DNS query and one NTP client request per target, with a 700 ms response timeout. Only protocol-valid replies are recorded. UDP silence is inconclusive, not proof a port is closed.")
                    .size(10.0).color(muted()));
                ui.label(egui::RichText::new("Native fingerprinting checks a curated set of common TCP services, identifies readable service banners and protocol responses, and derives cautious OS-family hints. It is limited to 1,024 target addresses per run.")
                    .size(10.0).color(muted()));
                if let Some(notice) = &self.fingerprint_notice {
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new(notice).size(10.5).color(if self.fingerprint_busy { cyan() } else { muted() }));
                }
                // Preview all configured ranges and the deduplicated target count.
                let target_text = self.network.trim();
                if !target_text.is_empty() {
                    match scanner::parse_networks(target_text) {
                        Ok(networks) => {
                            let total = scanner::target_count(&networks);
                            ui.add_space(10.0);
                            egui::Frame::new()
                                .fill(panel_alt())
                                .stroke(egui::Stroke::new(1.0_f32, border()))
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(10.0)
                                .show(ui, |ui| {
                                    ui.label(egui::RichText::new(format!(
                                        "SCAN PLAN  |  {} unique target ranges  |  {} addresses",
                                        networks.len(), total
                                    )).size(12.0).strong().color(cyan()));
                                    ui.add_space(5.0);
                                    for network in &networks {
                                        let hosts = if network.prefix_len() == 32 {
                                            1
                                        } else {
                                            network.hosts().count()
                                        };
                                        ui.label(egui::RichText::new(format!(
                                            "{}  |  {} targets",
                                            network, hosts
                                        )).size(11.0).monospace().color(white()));
                                    }
                                });
                        }
                        Err(message) => {
                            ui.add_space(5.0);
                            ui.label(egui::RichText::new(message).size(11.0)
                                .color(warning()));
                        }
                    }
                }
                if let Some(message) = &self.error {
                    ui.add_space(9.0);
                    egui::Frame::new().fill(panel_alt())
                        .stroke(egui::Stroke::new(1.0_f32, danger()))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(10.0).show(ui, |ui| {
                            ui.label(egui::RichText::new("SCAN ISSUE").size(9.0).strong().color(danger()));
                            ui.label(egui::RichText::new(message).size(11.0).color(white()));
                            ui.label(egui::RichText::new(scan_error_guidance(message)).size(10.0).color(muted()));
                        });
                }
                if self.scanning {
                    ui.add_space(12.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::ProgressBar::new(if self.total > 0 { self.checked as f32 / self.total as f32 } else { 0.0 })
                            .desired_width((ui.available_width() - 118.0).max(80.0))
                            .text(format!("Checking addresses  |  {} / {}", self.checked, self.total))
                            .fill(cyan()));
                        if ui.button(egui::RichText::new("Cancel scan").color(danger())).clicked() {
                            self.cancel_scan();
                        }
                    });
                }
            });
            ui.add_space(20.0);
            let visible_devices = self.filtered_inventory();
            let export_inventory = |ui: &mut egui::Ui, app: &mut Self| {
                if ui.button("Export inventory CSV").clicked() {
                    let contents = crate::history::export_inventory_csv(&visible_devices);
                    match save_csv_file("witn-inventory.csv", &contents) {
                        Ok(Some(path)) => { ui.colored_label(green(), format!("Saved: {}", path.display())); }
                        Ok(None) => {}
                        Err(message) => app.error = Some(message),
                    }
                }
            };
            if ui.available_width() < 560.0 {
                ui.label(egui::RichText::new("Discovered devices").size(16.0).strong());
                ui.label(egui::RichText::new(format!("{} shown / {} discovered", visible_devices.len(), self.devices.len())).size(10.0).color(muted()));
                export_inventory(ui, self);
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Discovered devices").size(16.0).strong());
                    ui.label(egui::RichText::new(format!("{} shown / {} discovered", visible_devices.len(), self.devices.len())).size(10.0).color(muted()));
                    export_inventory(ui, self);
                });
            }
            ui.add_space(8.0);

            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                .corner_radius(egui::CornerRadius::same(10)).inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                ui.set_width(ui.available_width());
                self.inventory_filters(ui);
                if !self.inventory_port_filter.trim().is_empty()
                    && !matches!(
                        self.inventory_port_filter.trim().parse::<u16>(),
                        Ok(1..=65535)
                    )
                {
                    ui.colored_label(warning(), "Enter a valid TCP port number from 1 to 65535.");
                }
                let inventory_width = ui.available_width();
                let card_columns: usize = if inventory_width >= 1_100.0 {
                    4
                } else if inventory_width >= 620.0 {
                    2
                } else {
                    1
                };
                let card_width = ((inventory_width
                    - 12.0 * (card_columns.saturating_sub(1) as f32))
                    / card_columns as f32)
                    .max(150.0);
                let card_content_width = (card_width - 20.0).max(130.0);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_width(pane_width(ui))
                    .max_height(520.0)
                    .show(ui, |ui| {
                        egui::Grid::new("devices_grid")
                            .num_columns(card_columns)
                            .spacing([12.0, 12.0])
                            .show(ui, |ui| {
                                for (index, device) in visible_devices.iter().enumerate() {
                                    egui::Frame::new()
                                        .fill(if self.selected == Some(device.ip) {
                                            panel_alt()
                                        } else {
                                            panel()
                                        })
                                        .stroke(egui::Stroke::new(
                                            if self.selected == Some(device.ip) {
                                                1.5
                                            } else {
                                                1.0
                                            },
                                            if self.selected == Some(device.ip) {
                                                cyan()
                                            } else {
                                                border()
                                            },
                                        ))
                                        .corner_radius(egui::CornerRadius::same(9))
                                        .inner_margin(10.0)
                                        .show(ui, |ui| {
                                            ui.set_width(card_content_width);
                                            if ui
                                                .selectable_label(
                                                    self.selected == Some(device.ip),
                                                    egui::RichText::new(device.ip.to_string())
                                                        .monospace()
                                                        .strong()
                                                        .size(13.0)
                                                        .color(cyan()),
                                                )
                                                .clicked()
                                            {
                                                self.selected = Some(device.ip);
                                            }
                                            ui.label(
                                                egui::RichText::new(
                                                    device.hostname
                                                        .as_deref()
                                                        .unwrap_or("Hostname not resolved"),
                                                )
                                                .size(11.0)
                                                .strong(),
                                            );
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{}  ·  {}",
                                                    device.manufacturer
                                                        .as_deref()
                                                        .unwrap_or("Unknown vendor"),
                                                    device_type_label(device)
                                                ))
                                                .size(9.5)
                                                .color(muted()),
                                            );
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "OS: {}",
                                                    device.os_fingerprint
                                                        .as_deref()
                                                        .unwrap_or("Not identified")
                                                ))
                                                .size(10.0)
                                                .color(white()),
                                            );
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "TCP: {}",
                                                    if device.open_ports.is_empty() {
                                                        "None detected".to_string()
                                                    } else {
                                                        device
                                                            .open_ports
                                                            .iter()
                                                            .map(u16::to_string)
                                                            .collect::<Vec<_>>()
                                                            .join(", ")
                                                    }
                                                ))
                                                .size(9.5)
                                                .color(muted()),
                                            );
                                            if !device.services.is_empty() {
                                                ui.label(
                                                    egui::RichText::new(
                                                        device.services.join(" · "),
                                                    )
                                                    .size(9.0)
                                                    .color(muted()),
                                                );
                                            }
                                        });
                                    if (index + 1) % card_columns == 0 {
                                        ui.end_row();
                                    }
                                }
                            });
                    });
                if self.devices.is_empty() {
                    ui.add_space(18.0);
                    ui.vertical_centered(|ui| {
                        ui.label(egui::RichText::new(if self.scanning { "Looking for devices..." } else if self.completed { "No devices were discovered. Check the target ranges, routing, firewall rules, and selected ports." } else { "Your discovered devices will appear here." })
                            .size(12.0).color(muted()));
                    });
                } else if visible_devices.is_empty() {
                    ui.add_space(18.0);
                    ui.vertical_centered(|ui| {
                        ui.label(egui::RichText::new("No devices match the current search and filters.").size(12.0).color(muted()));
                        if ui.button("Clear search and filters").clicked() {
                            self.inventory_search.clear();
                            self.inventory_port_filter.clear();
                            self.inventory_host_filter = "All devices".into();
                            self.inventory_sort = "IP address".into();
                        }
                    });
                }
                if let Some(device) = self.selected.and_then(|ip| self.devices.iter().find(|device| device.ip == ip)).cloned() {
                    ui.add_space(14.0);
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("DEVICE DETAILS").size(11.0).strong().color(cyan()));
                        ui.label(egui::RichText::new(device.ip.to_string()).monospace().strong().color(white()));
                        if ui.small_button("Copy IP").clicked() {
                            ui.ctx().copy_text(device.ip.to_string());
                        }
                        if ui.small_button("Copy all details").clicked() {
                            let details = format!(
                                "IP address: {}\nHostname: {}\nHostname source: {}\nMAC address: {}\nManufacturer: {}\nDevice classification: {}\nClassification source: {}\nICMP echo: {}\nOperating system: {}\nOS fingerprint source: {}\nOpen TCP ports: {}\nUDP responses: {}\nDetected services: {}\nProbe duration: {}",
                                device.ip,
                                device.hostname.as_deref().unwrap_or("Not resolved"),
                                device.hostname_source.as_deref().unwrap_or("Unavailable"),
                                device.mac_address.as_deref().unwrap_or("Unavailable"),
                                device.manufacturer.as_deref().unwrap_or("Unknown"),
                                device.device_type.as_deref().unwrap_or("Unclassified"),
                                device.device_type_source.as_deref().unwrap_or("No classification evidence"),
                                device.icmp_response_ms.map(|ms| format!("Reply received ({ms} ms)")).unwrap_or_else(|| "Not enabled or no reply".into()),
                                device.os_fingerprint.as_deref().map(|os| device.os_accuracy.map(|accuracy| format!("{os} ({accuracy}% confidence)")).unwrap_or_else(|| os.to_string())).unwrap_or_else(|| "Not fingerprinted".into()),
                                device.os_fingerprint_source.as_deref().unwrap_or("Unavailable"),
                                if device.open_ports.is_empty() { "None detected".into() } else { device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") },
                                if device.udp_responsive_ports.is_empty() { "No protocol-valid UDP response".into() } else { device.udp_responsive_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") },
                                if device.services.is_empty() { "None detected".into() } else { device.services.join("; ") },
                                device.response_ms.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "Not available".into())
                            );
                            ui.ctx().copy_text(details);
                        }
                        if ui.small_button("Close").clicked() {
                            self.selected = None;
                        }
                    });
                    ui.add_space(8.0);
                    pane_scroll(ui, false, None).show(ui, |ui| {
                    egui::Grid::new("selected_device_details").num_columns(3).striped(true).spacing([18.0, 8.0]).show(ui, |ui| {
                        let rows = [
                            ("Hostname", device.hostname.clone().unwrap_or_else(|| "Not resolved".into())),
                            ("Hostname source", device.hostname_source.clone().unwrap_or_else(|| "Unavailable".into())),
                            ("MAC address", device.mac_address.clone().unwrap_or_else(|| "Unavailable".into())),
                            ("Manufacturer", device.manufacturer.clone().unwrap_or_else(|| "Unknown".into())),
                            ("Device classification", device_type_label(&device).into()),
                            ("Classification source", device.device_type_source.clone().unwrap_or_else(|| "No classification evidence".into())),
                            ("Observation status", device_observation_status(&device).into()),
                            ("ICMP echo", device.icmp_response_ms.map(|ms| format!("Reply received ({ms} ms)")).unwrap_or_else(|| "Not enabled or no reply".into())),
                            ("Operating system", device.os_fingerprint.clone().map(|os| device.os_accuracy.map(|accuracy| format!("{os} ({accuracy}% confidence)")).unwrap_or(os)).unwrap_or_else(|| "Not fingerprinted".into())),
                            ("OS fingerprint source", device.os_fingerprint_source.clone().unwrap_or_else(|| "Unavailable".into())),
                            ("Open TCP ports", if device.open_ports.is_empty() { "None detected".into() } else { device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") }),
                            ("UDP responses", if device.udp_responsive_ports.is_empty() { "No protocol-valid response".into() } else { device.udp_responsive_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") }),
                            ("Detected services", if device.services.is_empty() { "None detected".into() } else { device.services.join("; ") }),
                            ("Probe duration", device.response_ms.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "Not available".into())),
                        ];
                        for (label, value) in rows {
                            ui.label(egui::RichText::new(label).size(10.5).color(muted()));
                            ui.label(egui::RichText::new(&value).size(11.0).color(white()));
                            if ui.small_button("Copy").clicked() {
                                ui.ctx().copy_text(value);
                            }
                            ui.end_row();
                        }
                    });
                    });
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new("Discovery observations are best-effort. Missing values mean the information was not available from the methods used; they do not prove the device lacks that capability.")
                        .size(9.5).color(muted()));
                }
            });
            ui.add_space(10.0);
            let discovery_engine = discovery::DiscoveryEngine::default();
            ui.label(
                egui::RichText::new(format!(
                    "{} ({}) uses selected TCP connection checks, with optional ICMP echo and protocol-specific DNS/NTP UDP probes. Devices that block or ignore these probes may not appear.",
                    discovery_engine.provider_name(),
                    discovery_engine.provider_id()
                ))
                .size(10.0)
                .color(muted()),
            );
            ui.add_space(18.0);
            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                .corner_radius(egui::CornerRadius::same(12)).inner_margin(18.0).show(ui, |ui| {
                    draw_discovered_topology(ui, &self.devices, &self.network, self.gateway_ip);
                });

            ui.add_space(22.0);
            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                .corner_radius(egui::CornerRadius::same(12)).inner_margin(18.0).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    draw_icon(ui, 0, cyan());
                    ui.label(egui::RichText::new("SNMPv3 infrastructure discovery").size(16.0).strong());
                    ui.label(egui::RichText::new("READ ONLY").size(9.0).strong().color(green()));
                });
                ui.label(egui::RichText::new("Query a managed device for its standard system identity. Use an SNMPv3 account configured on that device.")
                    .size(11.0).color(muted()));
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Target IP").size(11.0).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.snmp_target)
                        .hint_text("192.168.1.1").desired_width(ui.available_width().clamp(100.0, 220.0)));
                    ui.label(egui::RichText::new("Username").size(11.0).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.snmp_username)
                        .hint_text("SNMPv3 username").desired_width(ui.available_width().clamp(100.0, 220.0)));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Auth passphrase").size(11.0).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.snmp_auth_password)
                        .password(true).hint_text("Minimum 8 characters").desired_width(ui.available_width().clamp(100.0, 220.0)));
                    ui.label(egui::RichText::new("Privacy passphrase").size(11.0).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.snmp_privacy_password)
                        .password(true).hint_text("Minimum 8 characters").desired_width(ui.available_width().clamp(100.0, 220.0)));
                });
                ui.add_space(5.0);
                ui.label(egui::RichText::new("Security: SNMPv3 AuthPriv  |  SHA-256  |  AES-128  |  UDP/161")
                    .size(10.0).color(muted()));
                ui.horizontal_wrapped(|ui| {
                    let button = egui::Button::new(
                        egui::RichText::new(if self.snmp_busy { "Querying device..." } else { "Query device" })
                            .strong().color(egui::Color32::from_rgb(7, 19, 27))
                    ).fill(cyan()).corner_radius(egui::CornerRadius::same(7));
                    if ui.add_enabled(!self.snmp_busy, button).clicked() {
                        self.begin_snmp_probe();
                    }
                    if self.snmp_busy {
                        ui.spinner();
                        ui.label(egui::RichText::new("Waiting for SNMP response...").size(10.0).color(muted()));
                    }
                });
                if let Some(error) = &self.snmp_error {
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new(error).size(11.0)
                        .color(egui::Color32::from_rgb(255, 139, 130)));
                }
                if let Some(info) = &self.snmp_result {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.label(egui::RichText::new(format!("DEVICE RESPONSE  |  {}", info.target))
                        .size(10.0).strong().color(cyan()));
                    pane_scroll(ui, false, None).show(ui, |ui| {
                    egui::Grid::new("snmp_system_info").num_columns(2).spacing([16.0, 7.0]).show(ui, |ui| {
                        ui.label(egui::RichText::new("System name").color(muted()));
                        ui.label(&info.system_name);
                        ui.end_row();
                        ui.label(egui::RichText::new("System description").color(muted()));
                        ui.label(&info.system_description);
                        ui.end_row();
                        ui.label(egui::RichText::new("Object identifier").color(muted()));
                        ui.label(egui::RichText::new(&info.object_identifier).monospace());
                        ui.end_row();
                        ui.label(egui::RichText::new("Uptime").color(muted()));
                        ui.label(&info.uptime_ticks);
                        ui.end_row();
                    });
                    });
                    ui.add_space(12.0);
                    ui.label(egui::RichText::new(format!("VLANs  |  {} discovered", info.vlans.len()))
                        .size(10.0).strong().color(cyan()));
                    pane_scroll(ui, false, Some(130.0)).show(ui, |ui| {
                        egui::Grid::new("snmp_vlans").striped(true).spacing([14.0, 7.0]).show(ui, |ui| {
                            for heading in ["VLAN ID", "NAME", "OBSERVED PVID PORTS"] {
                                ui.label(egui::RichText::new(heading).size(9.0).strong().color(muted()));
                            }
                            ui.end_row();
                            for vlan in &info.vlans {
                                ui.label(&vlan.vlan_id);
                                ui.label(&vlan.name);
                                ui.label(&vlan.member_ports);
                                ui.end_row();
                            }
                        });
                    });
                    ui.add_space(12.0);
                    ui.label(egui::RichText::new(format!("LLDP NEIGHBORS  |  {} discovered", info.neighbors.len()))
                        .size(10.0).strong().color(cyan()));
                    pane_scroll(ui, false, Some(160.0)).show(ui, |ui| {
                        egui::Grid::new("snmp_lldp").striped(true).spacing([14.0, 7.0]).show(ui, |ui| {
                            for heading in ["LOCAL PORT INDEX", "REMOTE SYSTEM", "REMOTE PORT", "CHASSIS ID", "DESCRIPTION"] {
                                ui.label(egui::RichText::new(heading).size(9.0).strong().color(muted()));
                            }
                            ui.end_row();
                            for neighbor in &info.neighbors {
                                ui.label(&neighbor.local_port);
                                ui.label(&neighbor.remote_system);
                                ui.label(&neighbor.remote_port);
                                ui.label(egui::RichText::new(&neighbor.chassis_id).monospace().size(10.0));
                                ui.label(&neighbor.remote_description);
                                ui.end_row();
                            }
                        });
                    });
                    ui.add_space(12.0);
                    draw_lldp_topology(ui, info);
                    ui.add_space(14.0);
                    ui.label(egui::RichText::new(format!("INTERFACES  |  {} discovered", info.interfaces.len()))
                        .size(10.0).strong().color(cyan()));
                    pane_scroll(ui, false, Some(190.0)).show(ui, |ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        egui::Grid::new("snmp_interfaces").striped(true).min_col_width(72.0).spacing([14.0, 7.0]).show(ui, |ui| {
                            for heading in ["INDEX", "INTERFACE", "MAC ADDRESS", "ADMIN", "OPER", "MTU", "SPEED"] {
                                ui.label(egui::RichText::new(heading).size(9.0).strong().color(muted()));
                            }
                            ui.end_row();
                            for interface in &info.interfaces {
                                ui.label(interface.index.to_string());
                                ui.label(&interface.description);
                                ui.label(egui::RichText::new(&interface.mac_address).monospace().size(10.0));
                                ui.label(&interface.admin_status);
                                ui.label(&interface.oper_status);
                                ui.label(&interface.mtu);
                                ui.label(&interface.speed);
                                ui.end_row();
                            }
                        });
                    });
                }
                ui.add_space(5.0);
                ui.label(egui::RichText::new("Credentials are used for this query only and are not written to disk. This initial milestone exposes SNMP GET requests only; it does not change device configuration.")
                    .size(10.0).color(muted()));
            });
            }
            ui.add_space(36.0);
            });
        });

        let mut save_credentials_requested = false;
        let mut load_credentials_requested = false;
        let mut delete_credentials_requested = false;
        if self.settings_open {
            egui::Window::new("WITN Settings")
                .open(&mut self.settings_open)
                .default_size(egui::vec2(900.0, 760.0))
                .min_size(egui::vec2(420.0, 360.0))
                .max_size(egui::vec2(1120.0, 900.0))
                .resizable(true)
                .collapsible(false)
                .show(ctx, |ui| {
                    let settings_pane = ui.available_width().max(1.0);
                    constrain_pane(ui, settings_pane);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).max_width(settings_pane).show(ui, |ui| {
                        ui.set_width(settings_pane);
                        constrain_pane(ui, settings_pane);
                        egui::Frame::new()
                            .fill(panel_alt())
                            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(34, 91, 108)))
                            .corner_radius(egui::CornerRadius::same(12))
                            .inner_margin(egui::Margin::same(18))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(egui::RichText::new("SETTINGS & INTEGRATIONS").size(10.0).strong().color(cyan()));
                                        ui.add_space(3.0);
                                        ui.label(egui::RichText::new("Connect WITN to your network platforms").size(if ui.available_width() < 520.0 { 18.0 } else { 24.0 }).strong().color(white()));
                                        ui.label(egui::RichText::new("Manage API endpoints and credentials for authorized, read-only inventory access.")
                                            .size(11.0).color(muted()));
                                    });
                                    egui::Frame::new().fill(if LIGHT_MODE.load(std::sync::atomic::Ordering::Relaxed) { egui::Color32::from_rgb(19, 105, 73) } else { egui::Color32::from_rgb(21, 67, 59) })
                                        .corner_radius(egui::CornerRadius::same(6)).inner_margin(egui::Margin::symmetric(9, 5))
                                        .show(ui, |ui| {
                                            ui.label(egui::RichText::new("LOCAL CREDENTIAL VAULT").size(9.0).strong()
                                                .color(egui::Color32::WHITE));
                                        });
                                });
                            });

                        ui.add_space(18.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new("AVAILABLE INTEGRATIONS").size(11.0).strong().color(cyan()));
                            ui.label(egui::RichText::new("API connection tests and live retrieval are not enabled yet.")
                                .size(10.0).color(muted()));
                        });
                        ui.add_space(9.0);

                        let settings_stacked = ui.available_width() < 760.0;
                        let mut draw_meraki = |ui: &mut egui::Ui| {
                            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                                .corner_radius(egui::CornerRadius::same(10)).inner_margin(14.0)
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(egui::RichText::new("CISCO MERAKI").size(13.0).strong().color(white()));
                                        ui.label(egui::RichText::new("DASHBOARD API").size(9.0).strong().color(cyan()));
                                    });
                                    ui.label(egui::RichText::new("Organization devices, networks, clients, and appliance status.")
                                        .size(11.0).color(muted()));
                                    ui.add_space(12.0);
                                    ui.label(egui::RichText::new("API key").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.meraki_api_key).password(true)
                                        .hint_text("Enter Meraki API key").desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    ui.label(egui::RichText::new("Organization ID (optional)").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.meraki_organization_id)
                                        .hint_text("Meraki organization ID").desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    if ui.button("Apply session settings").clicked() {
                                        self.settings_notice = Some("Meraki settings applied in memory for this session.".into());
                                    }
                                });
                        };
                        let mut draw_mist = |ui: &mut egui::Ui| {
                            egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                                .corner_radius(egui::CornerRadius::same(10)).inner_margin(14.0)
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(egui::RichText::new("JUNIPER MIST").size(13.0).strong().color(white()));
                                        ui.label(egui::RichText::new("CLOUD API").size(9.0).strong().color(cyan()));
                                    });
                                    ui.label(egui::RichText::new("Wireless, switching, sites, access points, clients, and inventory.")
                                        .size(11.0).color(muted()));
                                    ui.add_space(12.0);
                                    ui.label(egui::RichText::new("API token").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.juniper_mist_api_token).password(true)
                                        .hint_text("Mist API token").desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    ui.label(egui::RichText::new("Organization ID").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.juniper_mist_org_id)
                                        .hint_text("Mist organization ID").desired_width(f32::INFINITY));
                                });
                        };
                        if settings_stacked {
                            draw_meraki(ui);
                            ui.add_space(12.0);
                            draw_mist(ui);
                        } else {
                            ui.columns(2, |columns| {
                                draw_meraki(&mut columns[0]);
                                draw_mist(&mut columns[1]);
                            });
                        }

                        ui.add_space(12.0);
                        egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                            .corner_radius(egui::CornerRadius::same(10)).inner_margin(14.0).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(egui::RichText::new("HPE ARUBA CENTRAL").size(13.0).strong().color(white()));
                                    ui.label(egui::RichText::new("CLOUD / ON-PREM").size(9.0).strong().color(cyan()));
                                });
                                ui.label(egui::RichText::new("Managed access points, switches, gateways, clients, sites, and network health.")
                                    .size(11.0).color(muted()));
                                ui.add_space(12.0);
                                if ui.available_width() < 640.0 {
                                    ui.label(egui::RichText::new("API base URL").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.aruba_central_base_url)
                                        .hint_text("https://<your-central-api-host>").desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    ui.label(egui::RichText::new("Client ID").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.aruba_central_client_id)
                                        .hint_text("OAuth client ID").desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    ui.label(egui::RichText::new("Client secret").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.aruba_central_client_secret).password(true)
                                        .hint_text("OAuth client secret").desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    ui.label(egui::RichText::new("Customer / tenant ID (if required)").size(10.0).strong().color(muted()));
                                    ui.add(egui::TextEdit::singleline(&mut self.aruba_central_customer_id)
                                        .hint_text("Customer or tenant ID").desired_width(f32::INFINITY));
                                } else {
                                    ui.columns(2, |columns| {
                                        columns[0].label(egui::RichText::new("API base URL").size(10.0).strong().color(muted()));
                                        columns[0].add(egui::TextEdit::singleline(&mut self.aruba_central_base_url)
                                            .hint_text("https://<your-central-api-host>").desired_width(f32::INFINITY));
                                        columns[0].add_space(8.0);
                                        columns[0].label(egui::RichText::new("Client ID").size(10.0).strong().color(muted()));
                                        columns[0].add(egui::TextEdit::singleline(&mut self.aruba_central_client_id)
                                            .hint_text("OAuth client ID").desired_width(f32::INFINITY));
                                        columns[1].label(egui::RichText::new("Client secret").size(10.0).strong().color(muted()));
                                        columns[1].add(egui::TextEdit::singleline(&mut self.aruba_central_client_secret).password(true)
                                            .hint_text("OAuth client secret").desired_width(f32::INFINITY));
                                        columns[1].add_space(8.0);
                                        columns[1].label(egui::RichText::new("Customer / tenant ID (if required)").size(10.0).strong().color(muted()));
                                        columns[1].add(egui::TextEdit::singleline(&mut self.aruba_central_customer_id)
                                            .hint_text("Customer or tenant ID").desired_width(f32::INFINITY));
                                    });
                                }
                            });

                        ui.add_space(12.0);
                        egui::Frame::new().fill(panel()).stroke(egui::Stroke::new(1.0_f32, border()))
                            .corner_radius(egui::CornerRadius::same(10)).inner_margin(14.0).show(ui, |ui| {
                                ui.label(egui::RichText::new("PLANNED CONNECTORS").size(11.0).strong().color(cyan()));
                                ui.add_space(8.0);
                                let connectors = [
                                    ("Cisco Catalyst Center", "Campus switching, wireless, assurance, and inventory."),
                                    ("Fortinet FortiManager / FortiGate", "Firewall inventory, interfaces, VPN status, and events."),
                                    ("Palo Alto Panorama", "Firewall inventory, device health, and managed network context."),
                                    ("Ubiquiti UniFi", "Gateway, switch, access point, client, and site health."),
                                    ("Ruckus One / SmartZone", "Wireless controller, access point, and client visibility."),
                                    ("ExtremeCloud IQ", "Switching, wireless, client, and site inventory."),
                                ];
                                if ui.available_width() < 640.0 {
                                    for (name, detail) in connectors {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(egui::RichText::new(name).size(10.5).strong().color(white()));
                                            ui.label(egui::RichText::new(detail).size(10.0).color(muted()));
                                        });
                                    }
                                } else {
                                    ui.columns(2, |columns| {
                                        for (index, (name, detail)) in connectors.iter().enumerate() {
                                            columns[index % 2].horizontal_wrapped(|ui| {
                                                ui.label(egui::RichText::new(*name).size(10.5).strong().color(white()));
                                                ui.label(egui::RichText::new(*detail).size(10.0).color(muted()));
                                            });
                                        }
                                    });
                                }
                            });

                        ui.add_space(12.0);
                        egui::Frame::new().fill(panel_alt())
                            .stroke(egui::Stroke::new(1.0_f32, border()))
                            .corner_radius(egui::CornerRadius::same(10)).inner_margin(14.0).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(egui::RichText::new("CREDENTIAL SECURITY").size(11.0).strong().color(cyan()));
                                    ui.label(egui::RichText::new("WINDOWS CREDENTIAL MANAGER").size(9.0).strong().color(muted()));
                                });
                                ui.label(egui::RichText::new("Saved API secrets are protected by the current Windows user profile. WITN does not store them in its own configuration files. Organization IDs and endpoint fields remain in memory for this session.")
                                    .size(11.0).color(white()));
                                ui.add_space(12.0);
                                ui.horizontal_wrapped(|ui| {
                                    let save = egui::Button::new(egui::RichText::new("Save credentials").strong().color(
                                        egui::Color32::from_rgb(7, 19, 27))).fill(cyan());
                                    if ui.add(save).clicked() { save_credentials_requested = true; }
                                    if ui.button("Load saved").clicked() { load_credentials_requested = true; }
                                    if ui.button("Delete saved").clicked() { delete_credentials_requested = true; }
                                });
                            });
                        if let Some(notice) = &self.settings_notice {
                            ui.add_space(10.0);
                            ui.label(egui::RichText::new(notice).size(10.0).color(green()));
                        }
                        ui.add_space(10.0);
                        ui.label(egui::RichText::new("Connector status: configuration only. WITN does not make vendor API requests in this version.")
                            .size(10.0).color(muted()));
                        ui.add_space(18.0);
                    });
                });
        }
        if save_credentials_requested {
            let entries = [
                ("meraki_api_key", self.meraki_api_key.as_str()),
                (
                    "juniper_mist_api_token",
                    self.juniper_mist_api_token.as_str(),
                ),
                (
                    "aruba_central_client_id",
                    self.aruba_central_client_id.as_str(),
                ),
                (
                    "aruba_central_client_secret",
                    self.aruba_central_client_secret.as_str(),
                ),
            ];
            let mut saved = 0usize;
            let mut errors = Vec::new();
            for (name, value) in entries {
                if !value.trim().is_empty() {
                    match credential_store::save_secret(name, value) {
                        Ok(()) => saved += 1,
                        Err(error) => errors.push(format!("{name}: {error}")),
                    }
                }
            }
            self.settings_notice = if errors.is_empty() {
                Some(format!(
                    "Saved {saved} credential(s) to the Windows Credential Manager."
                ))
            } else {
                Some(format!("Saved {saved}; errors: {}", errors.join("; ")))
            };
        }

        if load_credentials_requested {
            let mut loaded = 0usize;
            let mut errors = Vec::new();
            macro_rules! load_secret {
                ($name:literal, $field:ident) => {
                    match credential_store::load_secret($name) {
                        Ok(Some(value)) => {
                            self.$field = value;
                            loaded += 1;
                        }
                        Ok(None) => {}
                        Err(error) => errors.push(format!("{}: {}", $name, error)),
                    }
                };
            }
            load_secret!("meraki_api_key", meraki_api_key);
            load_secret!("juniper_mist_api_token", juniper_mist_api_token);
            load_secret!("aruba_central_client_id", aruba_central_client_id);
            load_secret!("aruba_central_client_secret", aruba_central_client_secret);
            self.settings_notice = if errors.is_empty() {
                Some(format!("Loaded {loaded} saved credential(s)."))
            } else {
                Some(format!("Loaded {loaded}; errors: {}", errors.join("; ")))
            };
        }

        if delete_credentials_requested {
            let names = [
                "meraki_api_key",
                "juniper_mist_api_token",
                "aruba_central_client_id",
                "aruba_central_client_secret",
            ];
            let mut deleted = 0usize;
            let mut errors = Vec::new();
            for name in names {
                match credential_store::delete_secret(name) {
                    Ok(true) => deleted += 1,
                    Ok(false) => {}
                    Err(error) => errors.push(format!("{name}: {error}")),
                }
            }
            self.settings_notice = if errors.is_empty() {
                Some(format!("Deleted {deleted} saved credential(s)."))
            } else {
                Some(format!("Deleted {deleted}; errors: {}", errors.join("; ")))
            };
            self.meraki_api_key.clear();
            self.juniper_mist_api_token.clear();
            self.aruba_central_client_id.clear();
            self.aruba_central_client_secret.clear();
        }

        egui::TopBottomPanel::bottom("footer")
            .frame(
                egui::Frame::new()
                    .fill(panel())
                    .inner_margin(egui::Margin::symmetric(20, 8))
                    .stroke(egui::Stroke::new(1.0_f32, border())),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new("WITN")
                            .strong()
                            .size(10.0)
                            .color(cyan()),
                    );
                    ui.label(
                        egui::RichText::new("Know what's connected.")
                            .size(10.0)
                            .color(muted()),
                    );
                    ui.label(
                        egui::RichText::new("NETWORK DISCOVERY  |  LOCAL-FIRST")
                            .size(9.0)
                            .color(muted()),
                    );
                });
            });

        let preferences = AppPreferences {
            theme_mode: self.theme_mode.min(2),
            inventory_search: self.inventory_search.clone(),
            inventory_port_filter: self.inventory_port_filter.clone(),
            inventory_host_filter: self.inventory_host_filter.clone(),
            inventory_sort: self.inventory_sort.clone(),
        };
        if self.preferences_loaded && self.last_saved_preferences.as_ref() != Some(&preferences) {
            match save_preferences(&preferences) {
                Ok(()) => {
                    self.last_saved_preferences = Some(preferences);
                    if self
                        .settings_notice
                        .as_deref()
                        .is_some_and(|message| message.starts_with("Could not "))
                    {
                        self.settings_notice = None;
                    }
                }
                Err(message) => self.settings_notice = Some(message),
            }
        }
    }
}

#[cfg(test)]
mod polish_tests {
    use super::{device_observation_status, device_type_label};
    use crate::discovery::Device;
    use std::net::Ipv4Addr;

    fn device() -> Device {
        Device {
            ip: Ipv4Addr::new(192, 0, 2, 10),
            hostname: None,
            hostname_source: None,
            mac_address: None,
            manufacturer: None,
            open_ports: Vec::new(),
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
    fn classifies_windows_from_os_observation() {
        let mut item = device();
        item.os_fingerprint = Some("Microsoft Windows 11".into());
        assert_eq!(device_type_label(&item), "Windows system");
    }

    #[test]
    fn classifies_printer_as_candidate_from_printing_ports() {
        let mut item = device();
        item.open_ports = vec![9100];
        assert_eq!(device_type_label(&item), "Printer candidate");
    }

    #[test]
    fn status_distinguishes_tcp_from_neighbor_cache_observations() {
        let mut item = device();
        assert_eq!(device_observation_status(&item), "IP address observed");
        item.mac_address = Some("00:11:22:33:44:55".into());
        assert_eq!(
            device_observation_status(&item),
            "Neighbor-cache observation"
        );
        item.open_ports = vec![443];
        assert_eq!(device_observation_status(&item), "TCP response observed");
    }

    #[test]
    fn persisted_sort_options_include_device_type() {
        assert!(super::INVENTORY_SORT_OPTIONS.contains(&"Device type"));
    }

    #[test]
    fn topology_layout_fits_narrow_panes() {
        let (width, columns, card_width) = super::topology_card_layout(280.0);
        assert_eq!(width, 280.0);
        assert_eq!(columns, 1);
        assert!(card_width <= 240.0);
        assert!(card_width >= 72.0);
    }

    #[test]
    fn topology_layout_uses_multiple_columns_when_wide() {
        let (_, columns, card_width) = super::topology_card_layout(980.0);
        assert!(columns >= 3);
        assert!(card_width >= 168.0);
    }

    #[test]
    fn elide_text_shortens_overflow() {
        assert_eq!(super::elide_text("short", 10), "short");
        assert_eq!(super::elide_text("abcdefghij", 6), "abcde…");
    }

    #[test]
    fn metric_columns_stack_on_narrow_widths() {
        assert_eq!(super::metric_column_count(480.0, 3), 1);
        assert_eq!(super::metric_column_count(700.0, 3), 2);
        assert_eq!(super::metric_column_count(980.0, 3), 3);
    }
}
