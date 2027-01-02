mod app;
mod credential_store;
mod discovery;
mod fingerprint;
mod history;
mod oui;
mod scanner;
mod snmp_discovery;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("WITN — Where in the Network")
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([720.0, 520.0])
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
