mod storage;

use eframe::egui::{self, Color32, RichText, Vec2};
use std::{
    process::{Command, ExitCode},
    thread,
};
use storage::Storage;

const WINDOW: Color32 = Color32::from_rgb(21, 26, 39);
const SIDEBAR: Color32 = Color32::from_rgb(30, 40, 65);
const TEXT: Color32 = Color32::from_rgb(237, 242, 255);
const MUTED: Color32 = Color32::from_rgb(166, 179, 205);
const ACCENT: Color32 = Color32::from_rgb(152, 180, 255);

#[derive(Clone, Copy, Default, PartialEq)]
enum Screen {
    #[default]
    Login,
    Signup,
    Reset,
    Recovery,
    Drive,
}

struct App {
    storage: Storage,
    screen: Screen,
    email: String,
    password: String,
    recovery_input: String,
    recovery_output: String,
    session: String,
    feedback: Option<(String, bool)>,
}

impl App {
    fn new(storage: Storage, ctx: &egui::Context) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.override_text_color = Some(TEXT);
        visuals.extreme_bg_color = Color32::from_rgb(14, 19, 31);
        visuals.selection.bg_fill = Color32::from_rgb(49, 75, 135);
        ctx.set_visuals(visuals);
        ctx.style_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 10.0);
            style.spacing.interact_size.y = 30.0;
            style.spacing.button_padding = egui::vec2(12.0, 5.0);
            style.visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(37, 47, 70);
        });
        Self {
            storage,
            screen: Screen::Login,
            email: String::new(),
            password: String::new(),
            recovery_input: String::new(),
            recovery_output: String::new(),
            session: String::new(),
            feedback: None,
        }
    }

    fn show(&mut self, screen: Screen) {
        self.screen = screen;
        self.password.clear();
        self.recovery_input.clear();
        self.recovery_output.clear();
        self.feedback = None;
    }

    fn submit(&mut self) {
        let result = match self.screen {
            Screen::Login => self
                .storage
                .login(&self.email, &self.password)
                .map(|email| {
                    self.session = email;
                    self.show(Screen::Drive);
                }),
            Screen::Signup | Screen::Reset => {
                let result = if self.screen == Screen::Signup {
                    self.storage.signup(&self.email, &self.password)
                } else {
                    self.storage
                        .reset(&self.email, &self.recovery_input, &self.password)
                };
                result.map(|code| {
                    self.show(Screen::Recovery);
                    self.recovery_output = code;
                })
            }
            _ => return,
        };
        if let Err(error) = result {
            self.feedback = Some((error, true));
        }
    }

    fn titlebar(ctx: &egui::Context) {
        egui::TopBottomPanel::top("titlebar")
            .frame(
                egui::Frame::new()
                    .fill(SIDEBAR)
                    .inner_margin(egui::Margin::symmetric(14, 7)),
            )
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let drag = ui.interact(rect, ui.id().with("drag"), egui::Sense::click_and_drag());
                if drag.drag_started() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
                if drag.double_clicked() {
                    toggle_maximize(ctx);
                }
                ui.horizontal(|ui| {
                    for (label, color, command) in [
                        (
                            "Close",
                            Color32::from_rgb(255, 97, 90),
                            Some(egui::ViewportCommand::Close),
                        ),
                        (
                            "Minimize",
                            Color32::from_rgb(255, 190, 66),
                            Some(egui::ViewportCommand::Minimized(true)),
                        ),
                        ("Maximize or restore", Color32::from_rgb(49, 207, 98), None),
                    ] {
                        let response = ui
                            .add_sized(
                                [18.0, 24.0],
                                egui::Button::new(RichText::new("●").size(16.0).color(color))
                                    .frame(false),
                            )
                            .on_hover_text(label);
                        if response.clicked() {
                            if let Some(command) = command {
                                ctx.send_viewport_cmd(command);
                            } else {
                                toggle_maximize(ctx);
                            }
                        }
                    }
                });
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "PenguinDrive",
                    egui::FontId::proportional(13.0),
                    MUTED,
                );
            });
    }

    fn sidebar(ctx: &egui::Context) {
        egui::SidePanel::left("brand")
            .exact_width(246.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(28))
            .show(ctx, |ui| {
                ui.add_space(65.0);
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(62.0, 62.0), egui::Sense::hover());
                let painter = ui.painter();
                painter.rect_filled(rect, 18.0, ACCENT);
                let origin = rect.min.to_vec2();
                let ink = Color32::from_rgb(28, 41, 78);
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(14.0, 24.0) + origin,
                        egui::pos2(48.0, 45.0) + origin,
                    ),
                    4.0,
                    ink,
                );
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(14.0, 19.0) + origin,
                        egui::pos2(31.0, 31.0) + origin,
                    ),
                    4.0,
                    ink,
                );
                ui.add_space(12.0);
                ui.label(RichText::new("PenguinDrive").size(26.0).strong());
                ui.label(
                    RichText::new("Local storage for your Linux desktop.")
                        .size(15.0)
                        .color(MUTED),
                );
            });
    }

    fn form(&mut self, ui: &mut egui::Ui) {
        let (title, description, submit) = match self.screen {
            Screen::Signup => (
                "Create an account",
                "Set up a local account on this computer.",
                "Create account",
            ),
            Screen::Reset => (
                "Reset password",
                "Use the recovery code you saved when you set up your account.",
                "Reset password",
            ),
            _ => ("Welcome back", "Sign in to manage PenguinDrive.", "Sign in"),
        };
        heading(ui, title, description);
        let mut enter = field(ui, "Email", "you@example.com", &mut self.email, false);
        if self.screen == Screen::Reset {
            enter |= field(
                ui,
                "Recovery code",
                "Enter your recovery code",
                &mut self.recovery_input,
                true,
            );
        }
        let password_label = if self.screen == Screen::Reset {
            "New password"
        } else {
            "Password"
        };
        let placeholder = if self.screen == Screen::Login {
            "Enter your password"
        } else {
            "At least 12 characters"
        };
        enter |= field(ui, password_label, placeholder, &mut self.password, true);
        ui.add_space(5.0);
        if primary(ui, submit) || enter {
            self.submit();
        }
        ui.horizontal_wrapped(|ui| {
            if self.screen == Screen::Login {
                if ui.link("Create an account").clicked() {
                    self.show(Screen::Signup);
                } else if ui.link("Forgot password?").clicked() {
                    self.show(Screen::Reset);
                }
            } else if ui.link("Back to sign in").clicked() {
                self.show(Screen::Login);
            }
        });
    }

    fn recovery(&mut self, ui: &mut egui::Ui) {
        heading(
            ui,
            "Save your recovery code",
            "Store this code somewhere safe. You’ll need it to reset your password.",
        );
        ui.label(
            RichText::new(&self.recovery_output)
                .monospace()
                .size(14.0)
                .color(ACCENT),
        );
        if ui.button("Copy recovery code").clicked() {
            ui.ctx().copy_text(self.recovery_output.clone());
            self.feedback = Some(("Recovery code copied.".into(), false));
        }
        ui.add_space(8.0);
        if primary(ui, "I saved my code") {
            self.show(Screen::Login);
        }
    }

    fn drive(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Your drive", &format!("Signed in as {}", self.session));
        ui.label(
            RichText::new(self.storage.drive.display().to_string())
                .monospace()
                .color(MUTED),
        );
        ui.add_space(12.0);
        if primary(ui, "Open in Files") {
            let result = self.storage.pin_to_files().and_then(|()| {
                let mut child = Command::new("nautilus")
                    .arg(&self.storage.drive)
                    .spawn()
                    .map_err(|error| format!("Could not open Files: {error}"))?;
                thread::spawn(move || {
                    let _ = child.wait();
                });
                Ok("Penguin Cloud added to Files.")
            });
            self.report(result);
        }
        if ui.button("Add to Files sidebar").clicked() {
            let result = self
                .storage
                .pin_to_files()
                .map(|()| "Penguin Cloud added to Files.");
            self.report(result);
        }
        if ui.link("Sign out").clicked() {
            self.session.clear();
            self.show(Screen::Login);
        }
    }

    fn report(&mut self, result: Result<&str, String>) {
        self.feedback = Some(match result {
            Ok(message) => (message.into(), false),
            Err(error) => (error, true),
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        Self::titlebar(ctx);
        if ctx.screen_rect().width() >= 670.0 {
            Self::sidebar(ctx);
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(WINDOW)
                    .inner_margin(egui::Margin::symmetric(32, 20)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(((ui.available_height() - 380.0) / 2.0).max(0.0));
                        ui.vertical_centered(|ui| {
                            let width = ui.available_width().min(360.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(width, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    let screen = self.screen;
                                    match screen {
                                        Screen::Recovery => self.recovery(ui),
                                        Screen::Drive => self.drive(ui),
                                        _ => self.form(ui),
                                    }
                                    if screen != self.screen {
                                        ui.ctx().request_repaint();
                                    }
                                    if let Some((message, is_error)) = &self.feedback {
                                        let color = if *is_error {
                                            Color32::LIGHT_RED
                                        } else {
                                            ACCENT
                                        };
                                        ui.label(RichText::new(message).color(color));
                                    }
                                },
                            );
                        });
                    });
            });
    }
}

fn toggle_maximize(ctx: &egui::Context) {
    let maximized = ctx.input(|input| input.viewport().maximized.unwrap_or(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
}

fn heading(ui: &mut egui::Ui, title: &str, description: &str) {
    ui.label(RichText::new(title).size(30.0).strong());
    ui.label(RichText::new(description).size(15.0).color(MUTED));
    ui.add_space(10.0);
}

fn field(ui: &mut egui::Ui, label: &str, hint: &str, value: &mut String, secret: bool) -> bool {
    let caption = ui.label(RichText::new(label).strong());
    let response = ui
        .add_sized(
            [ui.available_width(), 34.0],
            egui::TextEdit::singleline(value)
                .hint_text(hint)
                .password(secret)
                .char_limit(1024),
        )
        .labelled_by(caption.id);
    response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter))
}

fn primary(ui: &mut egui::Ui, label: &str) -> bool {
    ui.add_sized(
        [ui.available_width(), 38.0],
        egui::Button::new(RichText::new(label).strong().color(WINDOW))
            .fill(ACCENT)
            .corner_radius(8.0),
    )
    .clicked()
}

fn run() -> Result<(), String> {
    let storage = Storage::new()?;
    match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [] => {}
        [argument] if argument == "--pin-to-files" => {
            storage.pin_to_files()?;
            println!(
                "Penguin Cloud added to Files at {}",
                storage.drive.display()
            );
            return Ok(());
        }
        _ => return Err("Usage: penguin-drive [--pin-to-files]".into()),
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([850.0, 580.0])
            .with_min_inner_size([380.0, 420.0])
            .with_decorations(false)
            .with_app_id("penguin-drive"),
        ..Default::default()
    };
    eframe::run_native(
        "PenguinDrive",
        options,
        Box::new(|creation| Ok(Box::new(App::new(storage, &creation.egui_ctx)))),
    )
    .map_err(|error| error.to_string())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("PenguinDrive: {error}");
            ExitCode::FAILURE
        }
    }
}
