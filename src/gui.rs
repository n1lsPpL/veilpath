//! Native egui interface; all operations use the same App services as REST.
use crate::{
    app::App,
    relay::{InstanceConfig, RelayChoice, Target},
    types::InstanceId,
};
use eframe::egui::{self, Color32, RichText};
use std::{sync::Arc, time::Duration};

const ACCENT: Color32 = Color32::from_rgb(79, 209, 180);
const NAV: [&str; 9] = [
    "Dashboard",
    "Instances",
    "Circuits",
    "Relay Explorer",
    "Traffic",
    "Events",
    "API",
    "Settings",
    "About",
];
pub fn run(app: Arc<App>, runtime: tokio::runtime::Handle) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180., 780.])
            .with_min_inner_size([850., 580.]),
        ..Default::default()
    };
    eframe::run_native(
        "Veilpath",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            let mut style = (*cc.egui_ctx.style()).clone();
            style.spacing.item_spacing = egui::vec2(10., 10.);
            style.spacing.button_padding = egui::vec2(12., 7.);
            cc.egui_ctx.set_style(style);
            let (messages, rx) = tokio::sync::mpsc::channel(64);
            Ok(Box::new(Gui {
                app,
                runtime,
                page: 0,
                search: String::new(),
                relay_cache: RelayCache::default(),
                filter: 0,
                selected: None,
                label: String::new(),
                notice: String::new(),
                messages,
                rx,
                show_token: false,
                confirm_delete: None,
            }))
        }),
    )
}
#[derive(Default)]
struct RelayCache {
    directory: std::sync::Weak<crate::directory::DirectorySnapshot>,
    search: String,
    filter: usize,
    rows: Vec<crate::types::Fingerprint>,
}
struct Gui {
    relay_cache: RelayCache,
    app: Arc<App>,
    runtime: tokio::runtime::Handle,
    page: usize,
    search: String,
    filter: usize,
    selected: Option<InstanceId>,
    label: String,
    notice: String,
    messages: tokio::sync::mpsc::Sender<String>,
    rx: tokio::sync::mpsc::Receiver<String>,
    show_token: bool,
    confirm_delete: Option<InstanceId>,
}
impl Gui {
    fn build(&mut self, id: InstanceId) {
        let app = self.app.clone();
        let messages = self.messages.clone();
        self.notice = "Building route…".into();
        self.runtime.spawn(async move {
            let result = match Target::new("example.com", 443) {
                Ok(t) => app
                    .build(id, t)
                    .await
                    .map(|c| format!("Circuit {} is ready", c.id.0)),
                Err(e) => Err(e),
            };
            let _ = messages
                .send(result.unwrap_or_else(|e| e.to_string()))
                .await;
        });
    }
    fn dashboard(&mut self, ui: &mut egui::Ui) {
        let status = self.app.system();
        ui.label(RichText::new("Your routes. One local endpoint.").size(26.));
        ui.add_space(12.);
        ui.horizontal_wrapped(|ui| {
            for (label, value) in [
                ("RELAYS", status.bootstrap.relays.to_string()),
                ("INSTANCES", status.instances.to_string()),
                ("CIRCUITS", status.circuits.to_string()),
                ("STREAMS", status.streams.to_string()),
            ] {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_min_width(190.);
                    ui.label(RichText::new(label).small().color(Color32::GRAY));
                    ui.label(RichText::new(value).size(32.).color(ACCENT));
                });
            }
        });
        ui.add_space(22.);
        ui.heading("Network directory");
        ui.label(status.bootstrap.stage.replace('_', " "));
        ui.add(egui::ProgressBar::new(status.bootstrap.progress as f32 / 100.).show_percentage());
        if let Some(e) = status.bootstrap.error {
            ui.colored_label(Color32::LIGHT_RED, e);
        }
        if let Some(until) = status.bootstrap.valid_until {
            ui.label(format!(
                "Consensus valid until {} UTC",
                chrono::DateTime::from_timestamp(until, 0)
                    .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default()
            ));
        }
        ui.add_space(16.);
        ui.heading("Connections");
        ui.monospace(format!("HTTP proxy   {}", status.proxy_address));
        ui.monospace(format!("Control API  {}", status.api_address));
        ui.label("Every proxy request selects an instance using X-Route-Instance-ID.");
        ui.add_space(16.);
        ui.heading("Ephemeral by design");
        ui.label("Directory documents, guards and circuit state live in memory for this session. Every restart bootstraps again.");
    }
    fn instances(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.label);
            if ui.button("+ Create instance").clicked() {
                let cfg = InstanceConfig {
                    label: if self.label.is_empty() {
                        "New route".into()
                    } else {
                        self.label.clone()
                    },
                    ..Default::default()
                };
                match self.app.create(cfg) {
                    Ok(i) => {
                        self.selected = Some(i.id);
                        self.label.clear();
                    }
                    Err(e) => self.notice = e.to_string(),
                }
            }
        });
        let instances = self.app.instances();
        if instances.is_empty() {
            ui.add_space(30.);
            ui.label("Create an instance to choose your entry and exit relays.");
        }
        for instance in instances {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(format!("{} · {}", instance.id.0, instance.config.label));
                    ui.colored_label(
                        if instance.enabled {
                            ACCENT
                        } else {
                            Color32::GRAY
                        },
                        if instance.enabled {
                            "Enabled"
                        } else {
                            "Stopped"
                        },
                    );
                });
                ui.label(format!(
                    "{} circuits · {} streams",
                    instance.circuits, instance.streams
                ));
                ui.label(format!("Entry: {}", choice_label(&instance.config.entry)));
                ui.label(format!("Exit: {}", choice_label(&instance.config.exit)));
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Choose relays").clicked() {
                        self.selected = Some(instance.id);
                        self.page = 3;
                    }
                    if ui.button("Build circuit").clicked() {
                        self.build(instance.id);
                    }
                    if ui
                        .button(if instance.enabled { "Stop" } else { "Start" })
                        .clicked()
                        && let Err(e) = self.app.set_enabled(instance.id, !instance.enabled)
                    {
                        self.notice = e.to_string();
                    }
                    if ui.button("Automatic entry").clicked()
                        && let Err(e) = self.app.set_entry(instance.id, RelayChoice::Automatic)
                    {
                        self.notice = e.to_string();
                    }
                    if ui.button("Automatic exit").clicked()
                        && let Err(e) = self.app.set_exit(instance.id, RelayChoice::Automatic)
                    {
                        self.notice = e.to_string();
                    }
                    if ui.button("Delete…").clicked() {
                        self.confirm_delete = Some(instance.id);
                    }
                });
            });
        }
    }
    fn circuits(&mut self, ui: &mut egui::Ui) {
        let circuits = self.app.circuits();
        if circuits.is_empty() {
            ui.label("No circuits yet. Create an instance or build a route from Instances.");
        }
        for circuit in circuits {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(format!("Circuit {}", circuit.id.0));
                    ui.label(format!(
                        "Instance {} · {:?} · {}s",
                        circuit.instance_id.0, circuit.state, circuit.age_secs
                    ));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("YOU").color(ACCENT));
                    for hop in &circuit.path {
                        ui.label(">");
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.set_width(200.);
                                ui.label(
                                    RichText::new(hop.role.to_uppercase()).small().color(ACCENT),
                                );
                                ui.strong(&hop.nickname);
                                ui.monospace(hop.address.to_string());
                                if ui.small_button("Inspect").clicked() {
                                    self.search = hop.fingerprint.to_string();
                                    self.page = 3;
                                }
                            });
                        });
                    }
                });
                ui.label(format!(
                    "Build {} ms · {} streams · Sent {} · Received {}",
                    circuit.build_ms,
                    circuit.streams,
                    bytes(circuit.bytes_sent),
                    bytes(circuit.bytes_received)
                ));
                if let Some(e) = &circuit.failure {
                    ui.colored_label(Color32::LIGHT_RED, e);
                }
                ui.horizontal(|ui| {
                    if ui.button("Retire when idle").clicked() {
                        let _ = self.app.close_circuit(circuit.id, true);
                    }
                    if ui.button("Close now").clicked() {
                        let _ = self.app.close_circuit(circuit.id, false);
                    }
                });
            });
        }
    }
    fn relays(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Search");
            ui.text_edit_singleline(&mut self.search);
            egui::ComboBox::from_id_salt("relay-filter")
                .selected_text(["All relays", "Guards", "Exits"][self.filter])
                .show_ui(ui, |ui| {
                    for (i, s) in ["All relays", "Guards", "Exits"].iter().enumerate() {
                        ui.selectable_value(&mut self.filter, i, *s);
                    }
                });
        });
        ui.horizontal(|ui| {
            ui.label("Apply to instance");
            egui::ComboBox::from_id_salt("route-instance")
                .selected_text(
                    self.selected
                        .map(|i| i.0.to_string())
                        .unwrap_or_else(|| "Select…".into()),
                )
                .show_ui(ui, |ui| {
                    for instance in self.app.instances() {
                        ui.selectable_value(
                            &mut self.selected,
                            Some(instance.id),
                            format!("{} · {}", instance.id.0, instance.config.label),
                        );
                    }
                });
        });
        let Ok(directory) = self.app.directory.current() else {
            ui.label("Waiting for authenticated directory data…");
            return;
        };
        let cache = &mut self.relay_cache;
        if cache.directory.as_ptr() != Arc::as_ptr(&directory)
            || cache.search != self.search
            || cache.filter != self.filter
        {
            cache.directory = Arc::downgrade(&directory);
            cache.search.clone_from(&self.search);
            cache.filter = self.filter;
            let search = self.search.to_lowercase();
            let mut rows: Vec<_> = directory
                .relays
                .values()
                .filter(|r| {
                    (self.filter != 1 || r.flag("Guard"))
                        && (self.filter != 2 || r.flag("Exit"))
                        && (search.is_empty()
                            || r.nickname.to_lowercase().contains(&search)
                            || r.fingerprint.to_string().to_lowercase().contains(&search))
                })
                .collect();
            rows.sort_by_key(|r| std::cmp::Reverse(r.bandwidth));
            cache.rows.clear();
            cache.rows.extend(rows.into_iter().map(|r| r.fingerprint));
        }
        let relays = &cache.rows;
        ui.label(format!(
            "{} relays · sorted by consensus bandwidth",
            relays.len()
        ));
        egui::ScrollArea::vertical()
            .id_salt("relay-table")
            .show_rows(ui, 96., relays.len(), |ui, range| {
                for row in range {
                    let relay = &directory.relays[&relays[row]];
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.strong(&relay.nickname);
                            ui.label(relay.address.to_string());
                            ui.label(format!("{} KB/s", relay.bandwidth));
                            if relay.flag("Guard") {
                                ui.colored_label(ACCENT, "Guard");
                            }
                            if relay.flag("Exit") {
                                ui.colored_label(ACCENT, "Exit");
                            }
                        });
                        ui.monospace(relay.fingerprint.to_string());
                        ui.horizontal(|ui| {
                            if let Some(reason) = relay.unusable_reason() {
                                ui.colored_label(Color32::GRAY, reason);
                            }
                            if let Some(id) = self.selected {
                                if ui
                                    .add_enabled(relay.guard(), egui::Button::new("Pin entry"))
                                    .clicked()
                                {
                                    match self.app.set_entry(
                                        id,
                                        RelayChoice::Pinned {
                                            fingerprint: relay.fingerprint,
                                        },
                                    ) {
                                        Ok(_) => {
                                            self.notice =
                                                format!("Pinned entry for instance {}", id.0)
                                        }
                                        Err(e) => self.notice = e.to_string(),
                                    }
                                }
                                if ui
                                    .add_enabled(
                                        relay.exit(443, false),
                                        egui::Button::new("Pin exit"),
                                    )
                                    .clicked()
                                {
                                    match self.app.set_exit(
                                        id,
                                        RelayChoice::Pinned {
                                            fingerprint: relay.fingerprint,
                                        },
                                    ) {
                                        Ok(_) => {
                                            self.notice =
                                                format!("Pinned exit for instance {}", id.0)
                                        }
                                        Err(e) => self.notice = e.to_string(),
                                    }
                                }
                            }
                            if ui.small_button("Copy fingerprint").clicked() {
                                ui.ctx().copy_text(relay.fingerprint.to_string());
                            }
                        });
                    });
                }
            });
    }
    fn traffic(&mut self, ui: &mut egui::Ui) {
        for i in self.app.instances() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading(format!("{} · {}", i.id.0, i.config.label));
                ui.label(format!(
                    "Sent {}    Received {}    {} active streams",
                    bytes(i.bytes_sent),
                    bytes(i.bytes_received),
                    i.streams
                ));
            });
        }
    }
    fn events(&self, ui: &mut egui::Ui) {
        for event in self.app.history().iter().rev() {
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("#{}", event.sequence));
                ui.label(format!("{:?}", event.kind));
            });
        }
    }
    fn api(&mut self, ui: &mut egui::Ui) {
        ui.heading("A complete control surface");
        ui.label("Manage instances, choose relays, build circuits and consume events from your own tools.");
        ui.monospace(format!("http://{}/v1", self.app.config.api_bind));
        ui.add_space(14.);
        ui.checkbox(&mut self.show_token, "Reveal this session's API token");
        if self.show_token {
            ui.monospace(self.app.config.api_token.as_str());
        }
        if ui.button("Copy API token").clicked() {
            ui.ctx().copy_text(self.app.config.api_token.to_string());
        }
        ui.add_space(14.);
        ui.label("Authentication: Authorization: Bearer <token>");
        ui.label("OpenAPI: GET /v1/openapi.json");
        ui.label("Live events: GET /v1/events (SSE)");
        ui.monospace("curl --proxy http://127.0.0.1:8118\n  --proxy-header \"X-Route-Instance-ID: 1\"\n  https://example.com/");
    }
}
fn choice_label(c: &RelayChoice) -> String {
    match c {
        RelayChoice::Automatic => "Automatic".into(),
        RelayChoice::Pinned { fingerprint } => format!("Pinned · {fingerprint}"),
    }
}
fn bytes(n: u64) -> String {
    if n >= 1_048_576 {
        format!("{:.2} MiB", n as f64 / 1_048_576.)
    } else {
        format!("{:.1} KiB", n as f64 / 1024.)
    }
}
impl eframe::App for Gui {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.app.cancel.is_cancelled() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        while let Ok(message) = self.rx.try_recv() {
            self.notice = message;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        egui::SidePanel::left("navigation")
            .exact_width(190.)
            .show(ctx, |ui| {
                ui.add_space(14.);
                ui.label(RichText::new("VEILPATH").size(25.).strong().color(ACCENT));
                ui.label(
                    RichText::new("PRIVATE ROUTING")
                        .small()
                        .color(Color32::GRAY),
                );
                ui.add_space(30.);
                for (i, label) in NAV.iter().enumerate() {
                    if ui.selectable_label(self.page == i, *label).clicked() {
                        self.page = i;
                    }
                    ui.add_space(5.);
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(RichText::new("RAM-only · 0.1.0").small());
                    egui::widgets::global_theme_preference_buttons(ui);
                });
            });
        egui::TopBottomPanel::bottom("notice").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(10., 12.), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 3., ACCENT);
                ui.label(if self.notice.is_empty() {
                    self.app.directory.status.borrow().stage.replace('_', " ")
                } else {
                    self.notice.clone()
                });
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(12.);
            ui.heading(NAV[self.page]);
            ui.separator();
            ui.add_space(12.);
            if self.page == 3 { self.relays(ui); }
            else { egui::ScrollArea::vertical().show(ui, |ui| {
                match self.page {
                    0 => self.dashboard(ui), 1 => self.instances(ui),
                    2 => self.circuits(ui), 4 => self.traffic(ui),
                    5 => self.events(ui), 6 => self.api(ui),
                    7 => {
                        ui.heading("Session settings");
                        ui.label("Listener addresses and resource limits are set at startup with CLI options.");
                        let memory = crate::memory::status();
                        ui.label(format!("Sensitive-memory locking: best effort. {} currently locked; {} unsuccessful attempts.", bytes(memory.locked_bytes), memory.failed_attempts));
                        ui.label(memory.coverage);
                        ui.label("Stack temporaries, TLS buffers, hibernation and crash dumps are outside this protection.");
                        ui.label("Pinning relays and restarting without persistent guards change normal Tor guard-selection privacy properties.");
                    },
                    _ => {
                        ui.heading("Veilpath");
                        ui.label("Independent Rust Tor client · HTTP forward proxy");
                        ui.label("Protocol implementation based on the supplied Tor reconstruction guide and reference source.");
                        ui.label("Experimental software. A working circuit does not establish anonymity or production readiness.");
                        ui.label("No Tor executable, Arti client or SOCKS listener is used.");
                    }
                }
            }); }
        });
        if let Some(id) = self.confirm_delete {
            egui::Window::new("Delete instance?")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!(
                        "Instance {} and its active tunnels will close.",
                        id.0
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.confirm_delete = None;
                        }
                        if ui.button("Delete instance").clicked() {
                            let _ = self.app.delete(id);
                            self.confirm_delete = None;
                        }
                    });
                });
        }
    }
}
