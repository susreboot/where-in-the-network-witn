use crate::scanner::{self, Device, ScanEvent};
use eframe::egui;
use std::{
    net::Ipv4Addr,
    sync::mpsc::{self, Receiver},
};

const BG: egui::Color32 = egui::Color32::from_rgb(10, 15, 24);
const PANEL: egui::Color32 = egui::Color32::from_rgb(17, 25, 38);
const PANEL_ALT: egui::Color32 = egui::Color32::from_rgb(21, 31, 46);
const BORDER: egui::Color32 = egui::Color32::from_rgb(39, 53, 72);
const CYAN: egui::Color32 = egui::Color32::from_rgb(43, 210, 224);
const MUTED: egui::Color32 = egui::Color32::from_rgb(137, 155, 176);
const WHITE: egui::Color32 = egui::Color32::from_rgb(232, 240, 248);
const GREEN: egui::Color32 = egui::Color32::from_rgb(73, 211, 151);

pub fn configure_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = PANEL;
    style.visuals.extreme_bg_color = egui::Color32::from_rgb(8, 12, 19);
    style.visuals.faint_bg_color = PANEL_ALT;
    style.visuals.override_text_color = Some(WHITE);
    style.visuals.widgets.noninteractive.bg_fill = PANEL;
    style.visuals.widgets.noninteractive.fg_stroke.color = MUTED;
    style.visuals.widgets.inactive.bg_fill = PANEL_ALT;
    style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(29, 47, 63);
    style.visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, CYAN);
    style.visuals.widgets.active.bg_fill = egui::Color32::from_rgb(25, 64, 76);
    style.visuals.selection.bg_fill = egui::Color32::from_rgb(20, 104, 119);
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 9.0);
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
    egui::IconData { rgba, width: size as u32, height: size as u32 }
}

#[derive(Default)]
pub struct WitnApp {
    network: String,
    devices: Vec<Device>,
    receiver: Option<Receiver<ScanEvent>>,
    scanning: bool,
    checked: usize,
    total: usize,
    error: Option<String>,
    selected: Option<Ipv4Addr>,
    completed: bool,
}

impl WitnApp {
    fn begin_scan(&mut self) {
        match scanner::parse_network(&self.network) {
            Ok(network) => {
                let (tx, rx) = mpsc::channel();
                self.devices.clear();
                self.error = None;
                self.checked = 0;
                self.total = if network.prefix_len() == 32 { 1 } else { network.hosts().count() };
                self.selected = None;
                self.completed = false;
                self.scanning = true;
                self.receiver = Some(rx);
                scanner::start_scan(network, tx);
            }
            Err(message) => self.error = Some(message),
        }
    }

    fn poll_scan(&mut self, ctx: &egui::Context) {
        let Some(receiver) = self.receiver.take() else { return };
        let mut keep_receiver = true;
        while let Ok(event) = receiver.try_recv() {
            match event {
                ScanEvent::Progress { checked, total } => {
                    self.checked += checked;
                    self.total = total;
                }
                ScanEvent::DeviceFound(device) => self.devices.push(device),
                ScanEvent::DeviceUpdated(update) => {
                    if let Some(device) = self.devices.iter_mut().find(|device| device.ip == update.ip) {
                        if update.mac_address.is_some() {
                            device.mac_address = update.mac_address;
                            device.manufacturer = update.manufacturer;
                        }
                    } else {
                        // A neighbor-cache entry is evidence that a local host
                        // was seen even when it rejected every checked TCP port.
                        self.devices.push(update);
                    }
                }
                ScanEvent::Finished => {
                    self.scanning = false;
                    self.completed = true;
                    keep_receiver = false;
                    break;
                }
                ScanEvent::Failed(message) => {
                    self.scanning = false;
                    self.error = Some(message);
                    keep_receiver = false;
                    break;
                }
            }
        }
        if keep_receiver {
            self.receiver = Some(receiver);
        }
        if self.scanning { ctx.request_repaint_after(std::time::Duration::from_millis(80)); }
    }

    fn metric(ui: &mut egui::Ui, label: &str, value: String, note: impl Into<String>) {
        egui::Frame::new().fill(PANEL).stroke(egui::Stroke::new(1.0, BORDER))
            .corner_radius(egui::CornerRadius::same(10)).inner_margin(16.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new(label.to_uppercase()).size(10.0).strong().color(MUTED));
                ui.add_space(7.0);
                ui.label(egui::RichText::new(value).size(27.0).strong().color(WHITE));
                ui.label(egui::RichText::new(note.into()).size(11.0).color(MUTED));
            });
    }
}

impl eframe::App for WitnApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan(ctx);

        egui::TopBottomPanel::top("topbar").frame(
            egui::Frame::new().fill(PANEL).inner_margin(egui::Margin::symmetric(24, 15))
                .stroke(egui::Stroke::new(1.0, BORDER))
        ).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("◈").size(28.0).strong().color(CYAN));
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new("WITN").size(20.0).strong().color(WHITE));
                    ui.label(egui::RichText::new("WHERE IN THE NETWORK").size(9.0).strong().color(MUTED));
                });
                ui.add_space(18.0);
                ui.separator();
                ui.label(egui::RichText::new("NETWORK DISCOVERY").size(11.0).strong().color(MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new("●  LOCAL SCAN ENGINE").size(10.0).strong().color(GREEN));
                    ui.label(egui::RichText::new("v0.1.0  /  PREVIEW").size(10.0).color(MUTED));
                });
            });
        });

        egui::SidePanel::left("sidebar").exact_width(205.0).resizable(false)
            .frame(egui::Frame::new().fill(egui::Color32::from_rgb(12, 19, 29))
                .inner_margin(egui::Margin::same(18)))
            .show(ctx, |ui| {
                ui.add_space(10.0);
                ui.label(egui::RichText::new("WORKSPACE").size(10.0).strong().color(MUTED));
                ui.add_space(12.0);
                ui.label(egui::RichText::new("▦   Overview").size(13.0).strong().color(CYAN));
                ui.add_space(10.0);
                ui.label(egui::RichText::new("⌕   Device discovery").size(13.0).color(WHITE));
                ui.add_space(10.0);
                ui.label(egui::RichText::new("≡   Scan history").size(13.0).color(MUTED));
                ui.add_space(24.0);
                ui.separator();
                ui.add_space(14.0);
                ui.label(egui::RichText::new("ABOUT WITN").size(10.0).strong().color(MUTED));
                ui.add_space(8.0);
                ui.label(egui::RichText::new("A clearer view of what's connected to your network.").size(12.0).color(MUTED));
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.label(egui::RichText::new("KNOW WHAT'S CONNECTED.").size(9.0).strong().color(CYAN));
                    ui.label(egui::RichText::new("WITN  •  OPEN SOURCE").size(9.0).color(MUTED));
                });
            });

        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG)
            .inner_margin(egui::Margin::symmetric(28, 24))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new("Network overview").size(25.0).strong().color(WHITE));
                    ui.label(egui::RichText::new("Discover devices and understand what's happening on your network.")
                        .size(12.0).color(MUTED));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.scanning {
                        ui.label(egui::RichText::new("●  SCAN IN PROGRESS").size(10.0).strong().color(CYAN));
                    } else {
                        ui.label(egui::RichText::new("●  READY").size(10.0).strong().color(GREEN));
                    }
                });
            });
            ui.add_space(20.0);

            ui.columns(3, |columns| {
                Self::metric(&mut columns[0], "Devices discovered", self.devices.len().to_string(), "Responding on checked TCP ports");
                Self::metric(&mut columns[1], "Addresses checked", self.checked.to_string(), if self.total > 0 { format!("of {}", self.total) } else { "No scan run yet".to_string() });
                Self::metric(&mut columns[2], "Scan coverage", if self.total > 0 { format!("{:.0}%", self.checked as f32 / self.total as f32 * 100.0) } else { "—".into() }, "Address checks completed");
            });
            ui.add_space(18.0);

            egui::Frame::new().fill(PANEL).stroke(egui::Stroke::new(1.0, BORDER))
                .corner_radius(egui::CornerRadius::same(12)).inner_margin(18.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("⌁").size(20.0).color(CYAN));
                    ui.label(egui::RichText::new("Start a network scan").size(15.0).strong());
                });
                ui.label(egui::RichText::new("Enter an IPv4 address or CIDR range you are authorized to scan.")
                    .size(11.0).color(MUTED));
                ui.add_space(6.0);
                ui.label(egui::RichText::new("What is CIDR?").size(11.0).strong().color(CYAN));
                ui.label(egui::RichText::new("CIDR uses a slash and number to define how large a network range is. For example, 192.168.1.0/24 scans the local /24 network (254 host addresses). A /32 scans just one IP address. Smaller prefix numbers cover larger networks; WITN currently limits scans to 4,096 addresses.")
                    .size(10.0).color(MUTED));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.network)
                        .hint_text("Example: 192.168.1.0/24").desired_width(310.0));
                    let button = egui::Button::new(
                        egui::RichText::new(if self.scanning { "Scanning…" } else { "▶  Start scan" })
                            .strong().color(egui::Color32::from_rgb(7, 19, 27))
                    ).fill(CYAN).corner_radius(egui::CornerRadius::same(7));
                    if ui.add_enabled(!self.scanning, button).clicked() { self.begin_scan(); }
                });
                // Live subnet preview: parse independently so oversized ranges can
                // still be explained before the scanner enforces its safety limit.
                let subnet_text = self.network.trim();
                if !subnet_text.is_empty() {
                    let cidr_text = if subnet_text.contains('/') {
                        subnet_text.to_string()
                    } else {
                        format!("{subnet_text}/32")
                    };
                    match cidr_text.parse::<ipnet::Ipv4Net>() {
                        Ok(net) => {
                            let prefix = net.prefix_len();
                            let total_addresses = 1u64 << (32 - prefix);
                            let host_addresses = if prefix >= 31 {
                                total_addresses
                            } else {
                                total_addresses - 2
                            };
                            let within_limit = prefix >= 20;
                            ui.add_space(10.0);
                            egui::Frame::new()
                                .fill(PANEL_ALT)
                                .stroke(egui::Stroke::new(1.0, BORDER))
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(10.0)
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(egui::RichText::new("SUBNET PREVIEW")
                                            .size(11.0).strong().color(CYAN));
                                        ui.separator();
                                        ui.label(egui::RichText::new(format!("Network: {}", net.network()))
                                            .size(12.0).monospace().color(WHITE));
                                        ui.label(egui::RichText::new(format!("Broadcast: {}", net.broadcast()))
                                            .size(12.0).monospace().color(WHITE));
                                        ui.label(egui::RichText::new(format!("Host addresses: {host_addresses}"))
                                            .size(12.0).color(WHITE));
                                        ui.label(egui::RichText::new(format!("Total IPs: {total_addresses}"))
                                            .size(12.0).color(WHITE));
                                    });
                                    if !within_limit {
                                        ui.add_space(4.0);
                                        ui.label(egui::RichText::new("This range exceeds WITN's current 4,096-address scan limit.")
                                            .size(11.0).color(egui::Color32::from_rgb(255, 183, 102)));
                                    }
                                });
                        }
                        Err(_) => {
                            ui.add_space(5.0);
                            ui.label(egui::RichText::new("Enter a valid IPv4 address or CIDR range to preview its subnet.")
                                .size(11.0).color(MUTED));
                        }
                    }
                }
                if let Some(message) = &self.error {
                    ui.add_space(7.0);
                    ui.label(egui::RichText::new(message).size(11.0).color(egui::Color32::from_rgb(255, 139, 130)));
                }
                if self.scanning {
                    ui.add_space(12.0);
                    ui.add(egui::ProgressBar::new(if self.total > 0 { self.checked as f32 / self.total as f32 } else { 0.0 })
                        .text(format!("Checking addresses  •  {} / {}", self.checked, self.total))
                        .fill(CYAN));
                }
            });

            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Discovered devices").size(16.0).strong());
                ui.label(egui::RichText::new(format!("{} found", self.devices.len())).size(10.0).color(MUTED));
            });
            ui.add_space(8.0);

            egui::Frame::new().fill(PANEL).stroke(egui::Stroke::new(1.0, BORDER))
                .corner_radius(egui::CornerRadius::same(10)).inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                egui::ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                    egui::Grid::new("devices_grid").striped(true).min_col_width(90.0)
                        .spacing([18.0, 12.0]).show(ui, |ui| {
                        for heading in ["IP ADDRESS", "HOSTNAME", "MAC ADDRESS", "MANUFACTURER", "OPEN TCP PORTS", "PROBE DURATION"] {
                            ui.label(egui::RichText::new(heading).size(9.0).strong().color(MUTED));
                        }
                        ui.end_row();
                        let mut sorted = self.devices.clone();
                        sorted.sort_by_key(|device| device.ip);
                        for device in sorted {
                            ui.label(egui::RichText::new(device.ip.to_string()).monospace().size(12.0).color(CYAN));
                            ui.label(device.hostname.as_deref().unwrap_or("Not resolved"));
                            ui.label(egui::RichText::new(device.mac_address.as_deref().unwrap_or("Unavailable"))
                                .monospace().size(11.0));
                            ui.label(device.manufacturer.as_deref().unwrap_or("Unknown"));
                            ui.label(if device.open_ports.is_empty() { "None detected".to_string() } else { device.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") });
                            ui.label(device.response_ms.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "—".into()));
                            ui.end_row();
                        }
                    });
                    if self.devices.is_empty() {
                        ui.add_space(18.0);
                        ui.vertical_centered(|ui| {
                            ui.label(egui::RichText::new(if self.scanning { "Looking for devices…" } else if self.completed { "No devices responded on the checked TCP ports." } else { "Your discovered devices will appear here." })
                                .size(12.0).color(MUTED));
                            if self.completed {
                                ui.label(egui::RichText::new("A quiet result does not prove a device is offline. Firewalls may block connection attempts.")
                                    .size(10.0).color(MUTED));
                            }
                        });
                        ui.add_space(18.0);
                    }
                });
            });
            ui.add_space(10.0);
            ui.label(egui::RichText::new("Discovery uses TCP connection checks on selected common ports. Devices that block these checks may not appear.")
                .size(10.0).color(MUTED));
        });

        egui::TopBottomPanel::bottom("footer").frame(egui::Frame::new().fill(PANEL)
            .inner_margin(egui::Margin::symmetric(20, 8)).stroke(egui::Stroke::new(1.0, BORDER)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("WITN").strong().size(10.0).color(CYAN));
                    ui.label(egui::RichText::new("Know what's connected.").size(10.0).color(MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(egui::RichText::new("NETWORK DISCOVERY  •  LOCAL-FIRST").size(9.0).color(MUTED));
                    });
                });
            });
    }
}
