#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{path::PathBuf, process::Command};

use devharbour::discovery::{
    DiscoverySnapshot, EndpointKind, ProjectEndpoint, ProjectGroup, StopResult, scan_projects,
    stop_project,
};
use devharbour::model::{DoctorRequest, Protocol};
use devharbour::platform::WindowsProbe;
use devharbour::report::render_human;
use devharbour::{PlatformProbe, diagnose};
use eframe::egui::{self, Color32, RichText};

const REFRESH_INTERVAL: Duration = Duration::from_secs(3);
const ACCENT: Color32 = Color32::from_rgb(55, 190, 145);
const WARNING: Color32 = Color32::from_rgb(244, 180, 64);
const DANGER: Color32 = Color32::from_rgb(232, 90, 90);

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("DevHarbour")
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([820.0, 560.0]),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        "DevHarbour",
        options,
        Box::new(|creation_context| {
            configure_style(&creation_context.egui_ctx);
            Ok(Box::new(DevHarbourApp::new(&creation_context.egui_ctx)))
        }),
    )
}

fn configure_style(context: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(18, 22, 27);
    visuals.window_fill = Color32::from_rgb(25, 30, 36);
    visuals.faint_bg_color = Color32::from_rgb(30, 36, 43);
    visuals.selection.bg_fill = ACCENT;

    let mut style = (*context.style_of(egui::Theme::Dark)).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(9.0, 8.0);
    style.spacing.button_padding = egui::vec2(11.0, 6.0);
    context.set_style_of(egui::Theme::Dark, style);
    context.set_theme(egui::Theme::Dark);
}

struct DevHarbourApp {
    command_tx: Sender<WorkerCommand>,
    event_rx: Receiver<WorkerEvent>,
    snapshot: Option<DiscoverySnapshot>,
    scanning: bool,
    filter: String,
    show_other_listeners: bool,
    pending_stop: Option<PendingStop>,
    diagnosis: Option<(String, String)>,
    notice: Option<Notice>,
}

impl DevHarbourApp {
    fn new(context: &egui::Context) -> Self {
        let (command_tx, event_rx) = spawn_worker(context.clone());
        Self {
            command_tx,
            event_rx,
            snapshot: None,
            scanning: true,
            filter: String::new(),
            show_other_listeners: false,
            pending_stop: None,
            diagnosis: None,
            notice: None,
        }
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                WorkerEvent::Scanning(scanning) => self.scanning = scanning,
                WorkerEvent::Snapshot(snapshot) => {
                    self.snapshot = Some(snapshot);
                    self.scanning = false;
                }
                WorkerEvent::Diagnosis { title, report } => {
                    self.diagnosis = Some((title, report));
                    self.scanning = false;
                }
                WorkerEvent::StopFinished(result) => {
                    let failed = !result.failed.is_empty();
                    self.notice = Some(Notice {
                        text: stop_notice(&result),
                        error: failed,
                    });
                    self.scanning = true;
                }
                WorkerEvent::Failure(message) => {
                    self.notice = Some(Notice {
                        text: message,
                        error: true,
                    });
                    self.scanning = false;
                }
            }
        }
    }

    fn request_refresh(&mut self) {
        if self.command_tx.send(WorkerCommand::Refresh).is_ok() {
            self.scanning = true;
        }
    }

    fn project_card(&mut self, ui: &mut egui::Ui, project: &ProjectGroup) {
        let frame = egui::Frame::group(ui.style())
            .fill(Color32::from_rgb(24, 29, 35))
            .inner_margin(14)
            .corner_radius(10);
        frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(&project.name).size(19.0).strong());
                    ui.horizontal(|ui| {
                        badge(ui, &project.runtime, ACCENT);
                        ui.label(
                            RichText::new(format!(
                                "PID {}  •  running {}",
                                project.root_pid,
                                format_duration(
                                    now_unix_seconds()
                                        .saturating_sub(project.started_at_unix_seconds)
                                )
                            ))
                            .small()
                            .weak(),
                        );
                    });
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(egui::Button::new(
                            RichText::new("Stop project").color(DANGER),
                        ))
                        .on_hover_text(
                            "Stop the project process and its development-runtime children",
                        )
                        .clicked()
                    {
                        self.pending_stop = Some(PendingStop {
                            name: project.name.clone(),
                            root_pid: project.root_pid,
                            process_ids: project.all_pids(),
                            ports: project
                                .endpoints
                                .iter()
                                .map(|endpoint| endpoint.port)
                                .collect(),
                        });
                    }
                });
            });

            if let Some(directory) = &project.project_directory {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Project").small().weak());
                    ui.monospace(directory);
                    if ui.small_button("Open folder").clicked() {
                        match open_project_directory(directory) {
                            Ok(()) => {
                                self.notice = Some(Notice {
                                    text: format!("Opened {directory}"),
                                    error: false,
                                });
                            }
                            Err(message) => {
                                self.notice = Some(Notice {
                                    text: message,
                                    error: true,
                                });
                            }
                        }
                    }
                    if ui.small_button("Copy path").clicked() {
                        ui.ctx().copy_text(directory.clone());
                        self.notice = Some(Notice {
                            text: "Project path copied.".to_owned(),
                            error: false,
                        });
                    }
                });
            }

            ui.add_space(7.0);
            for endpoint in &project.endpoints {
                self.endpoint_row(ui, project, endpoint);
            }

            ui.add_space(4.0);
            egui::CollapsingHeader::new(format!(
                "{} process{}",
                project.processes.len(),
                if project.processes.len() == 1 {
                    ""
                } else {
                    "es"
                }
            ))
            .id_salt(("processes", project.root_pid))
            .show(ui, |ui| {
                for process in &project.processes {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(format!("PID {:>6}", process.pid));
                        ui.label(&process.executable);
                        if process.pid == project.root_pid {
                            badge(ui, "root", Color32::from_rgb(100, 145, 230));
                        }
                    });
                }
                if !project.command_summary.is_empty() {
                    ui.add_space(3.0);
                    ui.label(RichText::new("Launch command").small().weak());
                    ui.monospace(&project.command_summary);
                }
            });
        });
    }

    fn endpoint_row(
        &mut self,
        ui: &mut egui::Ui,
        project: &ProjectGroup,
        endpoint: &ProjectEndpoint,
    ) {
        ui.horizontal_wrapped(|ui| {
            let protocol = endpoint.protocol.to_string().to_uppercase();
            badge(
                ui,
                &format!("{protocol} {}", endpoint.port),
                endpoint_color(endpoint),
            );
            ui.label(endpoint_status(endpoint));
            if endpoint.exposed_to_lan {
                ui.label(RichText::new("LAN exposed").color(WARNING).small());
            } else {
                ui.label(RichText::new("local only").weak().small());
            }
            if let Some(http) = &endpoint.http
                && let Some(title) = &http.title
            {
                ui.label(RichText::new(title).italics());
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Diagnose").clicked() {
                    let _ = self.command_tx.send(WorkerCommand::Diagnose {
                        project: project.name.clone(),
                        port: endpoint.port,
                        protocol: endpoint.protocol,
                    });
                    self.scanning = true;
                }
                if let Some(url) = &endpoint.url {
                    if ui.small_button("Copy URL").clicked() {
                        ui.ctx().copy_text(url.clone());
                        self.notice = Some(Notice {
                            text: format!("Copied {url}"),
                            error: false,
                        });
                    }
                    if endpoint.kind == EndpointKind::Web && ui.small_button("Open").clicked() {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                    }
                }
            });
        });
    }

    fn show_stop_confirmation(&mut self, context: &egui::Context) {
        let Some(pending) = self.pending_stop.clone() else {
            return;
        };
        let response =
            egui::Modal::new(egui::Id::new("stop-project-confirmation")).show(context, |ui| {
                ui.set_width(420.0);
                ui.heading("Stop this project?");
                ui.label(format!(
                    "DevHarbour will terminate {} and {} related process{}.",
                    pending.name,
                    pending.process_ids.len(),
                    if pending.process_ids.len() == 1 {
                        ""
                    } else {
                        "es"
                    }
                ));
                ui.add_space(5.0);
                ui.label(format!(
                    "Ports: {}",
                    pending
                        .ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                ui.label(
                    RichText::new("Unsaved in-memory work handled by these processes may be lost.")
                        .color(WARNING),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let cancel = ui.button("Cancel").clicked();
                    let stop = ui
                        .add(egui::Button::new(
                            RichText::new("Stop project").color(DANGER).strong(),
                        ))
                        .clicked();
                    (cancel, stop)
                })
                .inner
            });
        if response.inner.0 || response.backdrop_response.clicked() {
            self.pending_stop = None;
        } else if response.inner.1 {
            if self
                .command_tx
                .send(WorkerCommand::Stop {
                    root_pid: pending.root_pid,
                    process_ids: pending.process_ids,
                })
                .is_ok()
            {
                self.scanning = true;
            }
            self.pending_stop = None;
        }
    }

    fn show_diagnosis(&mut self, context: &egui::Context) {
        let Some((title, report)) = self.diagnosis.clone() else {
            return;
        };
        let mut close = false;
        egui::Window::new(title)
            .id(egui::Id::new("diagnosis-window"))
            .default_size([720.0, 520.0])
            .resizable(true)
            .collapsible(false)
            .show(context, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.monospace(report);
                });
                ui.separator();
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        if close {
            self.diagnosis = None;
        }
    }
}

impl eframe::App for DevHarbourApp {
    fn logic(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        context.request_repaint_after(Duration::from_millis(500));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Frame::central_panel(ui.style())
            .inner_margin(18)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("DevHarbour").size(28.0).strong());
                        ui.label(
                            RichText::new("Running development projects, ports and processes")
                                .weak(),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!self.scanning, egui::Button::new("Refresh now"))
                            .clicked()
                        {
                            self.request_refresh();
                        }
                        if self.scanning {
                            ui.spinner();
                            ui.label("Scanning");
                        } else {
                            ui.label(RichText::new("● Live").color(ACCENT).strong());
                        }
                    });
                });
                ui.add_space(14.0);

                ui.horizontal(|ui| {
                    ui.label("Filter");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("project, runtime, port or page title")
                            .desired_width(340.0),
                    );
                    ui.checkbox(
                        &mut self.show_other_listeners,
                        "Show Windows and background listeners",
                    );
                });
                ui.add_space(10.0);

                if let Some(notice) = &self.notice {
                    let color = if notice.error { DANGER } else { ACCENT };
                    egui::Frame::new()
                        .fill(color.gamma_multiply(0.12))
                        .stroke(egui::Stroke::new(1.0, color))
                        .corner_radius(6)
                        .inner_margin(8)
                        .show(ui, |ui| {
                            ui.label(RichText::new(&notice.text).color(color));
                        });
                    ui.add_space(8.0);
                }

                let snapshot = self.snapshot.clone();
                if let Some(snapshot) = snapshot {
                    let projects: Vec<_> = snapshot
                        .projects
                        .iter()
                        .filter(|project| project.matches_filter(&self.filter))
                        .cloned()
                        .collect();
                    ui.horizontal(|ui| {
                        summary_value(ui, projects.len(), "projects");
                        summary_value(
                            ui,
                            projects.iter().map(|project| project.endpoints.len()).sum(),
                            "endpoints",
                        );
                        summary_value(
                            ui,
                            projects.iter().map(|project| project.processes.len()).sum(),
                            "processes",
                        );
                        ui.label(
                            RichText::new(format!(
                                "updated {} ago",
                                format_duration(
                                    now_unix_ms().saturating_sub(snapshot.scanned_at_unix_ms)
                                        / 1000
                                )
                            ))
                            .weak(),
                        );
                    });
                    ui.add_space(10.0);

                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if projects.is_empty() {
                                ui.vertical_centered(|ui| {
                                    ui.add_space(40.0);
                                    ui.heading("No matching development servers");
                                    ui.label(
                                        "DevHarbour will refresh automatically when one starts.",
                                    );
                                });
                            }
                            for project in &projects {
                                self.project_card(ui, project);
                                ui.add_space(10.0);
                            }

                            if self.show_other_listeners {
                                ui.add_space(6.0);
                                egui::CollapsingHeader::new(format!(
                                    "Other listeners ({})",
                                    snapshot.other_listeners.len()
                                ))
                                .default_open(true)
                                .show(ui, |ui| {
                                    for listener in &snapshot.other_listeners {
                                        ui.horizontal(|ui| {
                                            ui.monospace(format!(
                                                "{:>5} {}",
                                                listener.port,
                                                listener.protocol.to_string().to_uppercase()
                                            ));
                                            ui.label(format!(
                                                "{} (PID {})",
                                                listener.executable, listener.pid
                                            ));
                                            ui.label(
                                                RichText::new(
                                                    listener
                                                        .addresses
                                                        .iter()
                                                        .map(IpAddrDisplay::display)
                                                        .collect::<Vec<_>>()
                                                        .join(", "),
                                                )
                                                .weak()
                                                .small(),
                                            );
                                        });
                                    }
                                });
                            }
                            for warning in &snapshot.warnings {
                                ui.label(RichText::new(warning).color(WARNING).small());
                            }
                        });
                } else {
                    ui.vertical_centered(|ui| {
                        ui.add_space(80.0);
                        ui.spinner();
                        ui.heading("Scanning local listeners");
                        ui.label("Mapping ports to development processes and projects…");
                    });
                }
            });

        self.show_stop_confirmation(ui.ctx());
        self.show_diagnosis(ui.ctx());
    }
}

impl Drop for DevHarbourApp {
    fn drop(&mut self) {
        let _ = self.command_tx.send(WorkerCommand::Shutdown);
    }
}

#[derive(Clone)]
struct PendingStop {
    name: String,
    root_pid: u32,
    process_ids: Vec<u32>,
    ports: Vec<u16>,
}

struct Notice {
    text: String,
    error: bool,
}

enum WorkerCommand {
    Refresh,
    Diagnose {
        project: String,
        port: u16,
        protocol: Protocol,
    },
    Stop {
        root_pid: u32,
        process_ids: Vec<u32>,
    },
    Shutdown,
}

enum WorkerEvent {
    Scanning(bool),
    Snapshot(DiscoverySnapshot),
    Diagnosis { title: String, report: String },
    StopFinished(StopResult),
    Failure(String),
}

fn spawn_worker(context: egui::Context) -> (Sender<WorkerCommand>, Receiver<WorkerEvent>) {
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    thread::spawn(move || {
        scan_and_send(&event_tx, &context);
        loop {
            match command_rx.recv_timeout(REFRESH_INTERVAL) {
                Ok(WorkerCommand::Refresh) | Err(mpsc::RecvTimeoutError::Timeout) => {
                    scan_and_send(&event_tx, &context);
                }
                Ok(WorkerCommand::Diagnose {
                    project,
                    port,
                    protocol,
                }) => {
                    let _ = event_tx.send(WorkerEvent::Scanning(true));
                    let request = DoctorRequest {
                        port,
                        protocol,
                        host: None,
                    };
                    let report = diagnose(request, &WindowsProbe::new() as &dyn PlatformProbe);
                    let _ = event_tx.send(WorkerEvent::Diagnosis {
                        title: format!("{project} — port {port}"),
                        report: render_human(&report, true),
                    });
                    context.request_repaint();
                }
                Ok(WorkerCommand::Stop {
                    root_pid,
                    process_ids,
                }) => {
                    let _ = event_tx.send(WorkerEvent::Scanning(true));
                    let result = stop_project(root_pid, &process_ids);
                    let _ = event_tx.send(WorkerEvent::StopFinished(result));
                    thread::sleep(Duration::from_millis(350));
                    scan_and_send(&event_tx, &context);
                }
                Ok(WorkerCommand::Shutdown) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break;
                }
            }
        }
    });
    (command_tx, event_rx)
}

fn scan_and_send(event_tx: &Sender<WorkerEvent>, context: &egui::Context) {
    let _ = event_tx.send(WorkerEvent::Scanning(true));
    let snapshot = std::panic::catch_unwind(scan_projects);
    match snapshot {
        Ok(snapshot) => {
            let _ = event_tx.send(WorkerEvent::Snapshot(snapshot));
        }
        Err(_) => {
            let _ = event_tx.send(WorkerEvent::Failure(
                "The background scanner failed unexpectedly.".to_owned(),
            ));
        }
    }
    context.request_repaint();
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.8)))
        .corner_radius(5)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).small().strong());
        });
}

fn summary_value(ui: &mut egui::Ui, value: usize, label: &str) {
    egui::Frame::new()
        .fill(Color32::from_rgb(26, 32, 38))
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("{value} {label}"))
                    .color(Color32::LIGHT_GRAY)
                    .strong(),
            );
        });
}

fn endpoint_color(endpoint: &ProjectEndpoint) -> Color32 {
    match endpoint.kind {
        EndpointKind::Web => ACCENT,
        EndpointKind::Http => Color32::from_rgb(88, 155, 230),
        EndpointKind::Inspector => Color32::from_rgb(180, 120, 230),
        EndpointKind::Runtime => Color32::from_rgb(120, 135, 155),
        EndpointKind::Tcp => Color32::from_rgb(95, 150, 200),
        EndpointKind::Udp => Color32::from_rgb(215, 145, 70),
    }
}

fn endpoint_status(endpoint: &ProjectEndpoint) -> String {
    match (&endpoint.kind, &endpoint.http) {
        (EndpointKind::Web, Some(http)) => format!("Web • HTTP {}", http.status_code),
        (EndpointKind::Http, Some(http)) => format!("HTTP {}", http.status_code),
        (EndpointKind::Inspector, _) => "Node inspector".to_owned(),
        (EndpointKind::Runtime, _) => "Runtime channel".to_owned(),
        (EndpointKind::Udp, _) => "UDP endpoint".to_owned(),
        _ => "Listening".to_owned(),
    }
}

fn stop_notice(result: &StopResult) -> String {
    let mut message = result.summary();
    if !result.already_exited.is_empty() {
        message.push_str(&format!(
            " {} process{} had already exited.",
            result.already_exited.len(),
            if result.already_exited.len() == 1 {
                ""
            } else {
                "es"
            }
        ));
    }
    if !result.failed.is_empty() {
        message.push_str(" Try running DevHarbour as the same user that started the server.");
    }
    message
}

fn open_project_directory(directory: &str) -> Result<(), String> {
    let system_root = std::env::var_os("SystemRoot")
        .ok_or_else(|| "Windows did not provide the SystemRoot directory.".to_owned())?;
    let explorer = PathBuf::from(system_root).join("explorer.exe");
    if !explorer.is_file() {
        return Err(format!(
            "Windows Explorer was not found at {}",
            explorer.display()
        ));
    }
    Command::new(explorer)
        .arg(directory)
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open the project folder: {error}"))
}

fn format_duration(seconds: u64) -> String {
    match seconds {
        0..=4 => "just now".to_owned(),
        5..=59 => format!("{seconds}s"),
        60..=3599 => format!("{}m", seconds / 60),
        3600..=86_399 => format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60),
        _ => format!("{}d {}h", seconds / 86_400, (seconds % 86_400) / 3600),
    }
}

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

struct IpAddrDisplay;

impl IpAddrDisplay {
    fn display(address: &std::net::IpAddr) -> String {
        address.to_string()
    }
}
