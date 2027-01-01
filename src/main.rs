mod app;
mod discovery;
mod scanner;
mod nmap;
mod snmp_discovery;
mod credential_store;
mod history;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("WITN — Where in the Network")
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([1040.0, 680.0])
            .with_icon(app::window_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "WITN — Where in the Network",
        options,
        Box::new(|cc| {
            app::configure_style(&cc.egui_ctx);
            Ok(Box::new(app::WitnApp::default()))
        }),
    )
}
