mod icon;
mod macos;
mod profiles;
mod settings;
mod state;

use std::thread;
use std::time::{Duration, Instant};

use myvpn_core::{
    BoringTunController, ProfileStore, ProfileSummary, PublicIpInfo, TunnelController,
    TunnelStatus, fetch_public_ip, is_helper_available,
};
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use serde::Deserialize;
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS, WindowBuilderExtMacOS};
use tao::window::{Window, WindowBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, Rect, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::{WebView, WebViewBuilder};

use crate::icon::{IconKind, build_icon, write_app_icon_png};
use crate::macos::{
    ElevateError, connect_profile, disable_passwordless_helper, disconnect_profile,
    enable_passwordless_helper, send_notification, switch_profile,
};
use crate::profiles::{import_client_conf, remove_stored_profile};
use crate::settings::SettingsStore;
use crate::state::{AppState, BusyAction, PublicIpState, unix_now_secs};

const UI_HTML: &str = include_str!("../ui/index.html");
const POPOVER_WIDTH: f64 = 344.0;
const POPOVER_HEIGHT: f64 = 556.0;
const POLL_INTERVAL: Duration = Duration::from_millis(1500);
const TOGGLE_DEBOUNCE: Duration = Duration::from_millis(260);

const ID_CTX_IMPORT: &str = "ctx:import";
const ID_CTX_QUIT_DISCONNECT: &str = "ctx:quit_disconnect";
const ID_CTX_QUIT_KEEP: &str = "ctx:quit_keep";

#[derive(Debug)]
enum UserEvent {
    Tray(TrayIconEvent),
    ContextMenu(MenuEvent),
    WebIpc(String),
    PollSnapshot {
        profiles: Vec<ProfileSummary>,
        active_tunnel: Option<TunnelStatus>,
        passwordless_enabled: bool,
        polled_at: Instant,
    },
    PublicIpResult(Result<PublicIpInfo, String>),
    HelperToggleFinished {
        enabling: bool,
        result: Result<(), ElevateError>,
    },
    ActionFinished {
        action_label: String,
        result: Result<(), ElevateError>,
        quit_after: bool,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum WebIpcMessage {
    Ready,
    Hide,
    ToggleConnection,
    SelectProfile { profile: String },
    RemoveProfile { profile: String },
    ImportProfile,
    RefreshIp,
    SetAutoConnect { enabled: bool },
    TogglePasswordless,
    ClearError,
    QuitDisconnect,
    QuitKeep,
}

fn main() {
    // Headless build-time helper used by `scripts/bundle-macos.sh` to generate AppIcon.icns.
    let mut cli_args = std::env::args_os().skip(1);
    if let Some(flag) = cli_args.next()
        && flag == "--render-app-icon"
    {
        let Some(out_path) = cli_args.next() else {
            eprintln!("usage: myvpn-tray --render-app-icon <output.png>");
            std::process::exit(2);
        };
        if let Err(err) = write_app_icon_png(std::path::Path::new(&out_path)) {
            eprintln!("error: failed to render app icon: {err}");
            std::process::exit(1);
        }
        return;
    }

    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    event_loop.set_activation_policy(ActivationPolicy::Accessory);

    let proxy = event_loop.create_proxy();

    // Forward tray clicks and right-click context menu events into the tao event loop.
    let tray_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event));
    }));

    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::ContextMenu(event));
    }));

    // Build borderless, transparent, always-on-top popover window (initially hidden).
    let mut window_builder = WindowBuilder::new()
        .with_title("MyVPN")
        .with_inner_size(LogicalSize::new(POPOVER_WIDTH, POPOVER_HEIGHT))
        .with_decorations(false)
        .with_transparent(true)
        .with_resizable(false)
        .with_always_on_top(true)
        .with_visible(false);

    #[cfg(target_os = "macos")]
    {
        window_builder = window_builder.with_has_shadow(true);
    }

    let window = window_builder
        .build(&event_loop)
        .expect("failed to create popover window");
    window.set_visible_on_all_workspaces(true);

    let ipc_proxy = proxy.clone();
    let webview = WebViewBuilder::new()
        .with_transparent(true)
        .with_background_color((0, 0, 0, 0))
        .with_html(UI_HTML)
        .with_ipc_handler(move |req| {
            let _ = ipc_proxy.send_event(UserEvent::WebIpc(req.into_body()));
        })
        .build(&window)
        .expect("failed to create WKWebView for popover");

    spawn_poller(proxy.clone());

    let settings_store = SettingsStore::default_store().ok();
    let mut state = AppState::default();
    if let Some(ref store) = settings_store {
        state.settings = store.load();
    }

    let mut tray_icon: Option<TrayIcon> = None;
    let mut last_icon_kind: Option<IconKind> = None;
    let mut last_ctx_connected: Option<bool> = None;
    let mut popover_visible = false;
    let mut last_hidden_at: Option<Instant> = None;
    let mut dialog_open = false;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {
                let (profiles, active_tunnel, passwordless_enabled) = read_local_snapshot();
                state.profiles = profiles;
                state.active_tunnel = active_tunnel;
                state.passwordless_enabled = passwordless_enabled;
                state.reconcile_selected_profile();
                state.update_telemetry(Instant::now());

                if state.should_refresh_public_ip() {
                    state.public_ip = PublicIpState::Fetching;
                    spawn_public_ip_lookup(proxy.clone());
                }

                let initial_icon_kind = state.icon_kind();
                let icon = build_icon(initial_icon_kind).expect("failed to build tray icon");
                let ctx_menu = build_context_menu(state.active_tunnel.is_some());

                let tray = TrayIconBuilder::new()
                    .with_tooltip(state.tooltip())
                    .with_icon(icon)
                    .with_icon_as_template(true)
                    .with_menu_on_left_click(false)
                    .with_menu_on_right_click(true)
                    .with_menu(Box::new(ctx_menu))
                    .build()
                    .expect("failed to create macOS menu bar icon");

                tray_icon = Some(tray);
                last_icon_kind = Some(initial_icon_kind);
                last_ctx_connected = Some(state.active_tunnel.is_some());

                // Auto-Connect on launch if enabled and a valid profile is available.
                if state.settings.auto_connect
                    && state.active_tunnel.is_none()
                    && let Some(target) = state.selected_profile.clone()
                {
                    trigger_connect(&mut state, target, &proxy);
                }

                push_ui_state(&webview, &state);
            }

            Event::WindowEvent {
                event: WindowEvent::Focused(false),
                ..
            } => {
                if popover_visible && !dialog_open {
                    hide_popover(&window, &mut popover_visible, &mut last_hidden_at);
                }
            }

            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                hide_popover(&window, &mut popover_visible, &mut last_hidden_at);
            }

            Event::UserEvent(UserEvent::Tray(TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            })) => {
                let recently_hidden = last_hidden_at.is_some_and(|t| t.elapsed() < TOGGLE_DEBOUNCE);
                if popover_visible {
                    hide_popover(&window, &mut popover_visible, &mut last_hidden_at);
                } else if !recently_hidden {
                    position_popover_under_tray(&window, rect);
                    push_ui_state(&webview, &state);
                    window.set_visible(true);
                    window.set_focus();
                    popover_visible = true;
                }
            }

            Event::UserEvent(UserEvent::ContextMenu(menu_event)) => match menu_event.id.as_ref() {
                ID_CTX_IMPORT => {
                    handle_import_profile(
                        &window,
                        popover_visible,
                        &mut state,
                        settings_store.as_ref(),
                        &mut dialog_open,
                    );
                    sync_all(
                        tray_icon.as_ref(),
                        &webview,
                        &state,
                        &mut last_icon_kind,
                        &mut last_ctx_connected,
                    );
                }
                ID_CTX_QUIT_DISCONNECT => {
                    handle_quit_disconnect(&mut state, &proxy, control_flow);
                    sync_all(
                        tray_icon.as_ref(),
                        &webview,
                        &state,
                        &mut last_icon_kind,
                        &mut last_ctx_connected,
                    );
                }
                ID_CTX_QUIT_KEEP => {
                    *control_flow = ControlFlow::Exit;
                }
                _ => {}
            },

            Event::UserEvent(UserEvent::WebIpc(raw)) => {
                let Ok(msg) = serde_json::from_str::<WebIpcMessage>(&raw) else {
                    return;
                };
                match msg {
                    WebIpcMessage::Ready => {
                        push_ui_state(&webview, &state);
                    }
                    WebIpcMessage::Hide => {
                        hide_popover(&window, &mut popover_visible, &mut last_hidden_at);
                    }
                    WebIpcMessage::ClearError => {
                        state.last_error = None;
                        push_ui_state(&webview, &state);
                    }
                    WebIpcMessage::RefreshIp => {
                        state.public_ip = PublicIpState::Fetching;
                        push_ui_state(&webview, &state);
                        spawn_public_ip_lookup(proxy.clone());
                    }
                    WebIpcMessage::SetAutoConnect { enabled } => {
                        state.settings.auto_connect = enabled;
                        if let Some(ref store) = settings_store {
                            let _ = store.save(&state.settings);
                        }
                        push_ui_state(&webview, &state);
                    }
                    WebIpcMessage::TogglePasswordless => {
                        let enabling = !state.passwordless_enabled;
                        let proxy = proxy.clone();
                        thread::spawn(move || {
                            let result = if enabling {
                                enable_passwordless_helper()
                            } else {
                                disable_passwordless_helper()
                            };
                            let _ = proxy
                                .send_event(UserEvent::HelperToggleFinished { enabling, result });
                        });
                    }
                    WebIpcMessage::ImportProfile => {
                        handle_import_profile(
                            &window,
                            popover_visible,
                            &mut state,
                            settings_store.as_ref(),
                            &mut dialog_open,
                        );
                        sync_all(
                            tray_icon.as_ref(),
                            &webview,
                            &state,
                            &mut last_icon_kind,
                            &mut last_ctx_connected,
                        );
                    }
                    WebIpcMessage::RemoveProfile { profile } => {
                        if state.busy.is_some() {
                            return;
                        }
                        handle_remove_profile(
                            &window,
                            popover_visible,
                            &profile,
                            &mut state,
                            settings_store.as_ref(),
                            &mut dialog_open,
                        );
                        sync_all(
                            tray_icon.as_ref(),
                            &webview,
                            &state,
                            &mut last_icon_kind,
                            &mut last_ctx_connected,
                        );
                    }
                    WebIpcMessage::SelectProfile { profile } => {
                        if state.busy.is_some() {
                            return;
                        }
                        if !state.profiles.iter().any(|p| p.name == profile) {
                            return;
                        }
                        state.selected_profile = Some(profile.clone());
                        state.settings.last_profile = Some(profile.clone());
                        if let Some(ref store) = settings_store {
                            let _ = store.save(&state.settings);
                        }
                        // If currently connected to a different profile, switch cleanly.
                        if let Some(curr) = state.active_profile_name().map(ToOwned::to_owned)
                            && curr != profile
                        {
                            trigger_switch(&mut state, curr, profile, &proxy);
                        }
                        sync_all(
                            tray_icon.as_ref(),
                            &webview,
                            &state,
                            &mut last_icon_kind,
                            &mut last_ctx_connected,
                        );
                    }
                    WebIpcMessage::ToggleConnection => {
                        if state.busy.is_some() {
                            return;
                        }
                        if let Some(active) = state.active_profile_name().map(ToOwned::to_owned) {
                            trigger_disconnect(&mut state, active, false, &proxy);
                        } else if let Some(target) = state.selected_profile.clone() {
                            state.settings.last_profile = Some(target.clone());
                            if let Some(ref store) = settings_store {
                                let _ = store.save(&state.settings);
                            }
                            trigger_connect(&mut state, target, &proxy);
                        }
                        sync_all(
                            tray_icon.as_ref(),
                            &webview,
                            &state,
                            &mut last_icon_kind,
                            &mut last_ctx_connected,
                        );
                    }
                    WebIpcMessage::QuitDisconnect => {
                        handle_quit_disconnect(&mut state, &proxy, control_flow);
                        sync_all(
                            tray_icon.as_ref(),
                            &webview,
                            &state,
                            &mut last_icon_kind,
                            &mut last_ctx_connected,
                        );
                    }
                    WebIpcMessage::QuitKeep => {
                        *control_flow = ControlFlow::Exit;
                    }
                }
            }

            Event::UserEvent(UserEvent::PollSnapshot {
                profiles,
                active_tunnel,
                passwordless_enabled,
                polled_at,
            }) => {
                state.profiles = profiles;
                state.active_tunnel = active_tunnel;
                state.passwordless_enabled = passwordless_enabled;
                state.reconcile_selected_profile();
                state.update_telemetry(polled_at);

                if state.should_refresh_public_ip() {
                    state.public_ip = PublicIpState::Fetching;
                    spawn_public_ip_lookup(proxy.clone());
                }

                sync_all(
                    tray_icon.as_ref(),
                    &webview,
                    &state,
                    &mut last_icon_kind,
                    &mut last_ctx_connected,
                );
            }

            Event::UserEvent(UserEvent::PublicIpResult(res)) => {
                state.public_ip = match res {
                    Ok(info) => PublicIpState::Resolved(info),
                    Err(err) => PublicIpState::Unavailable(err),
                };
                push_ui_state(&webview, &state);
            }

            Event::UserEvent(UserEvent::HelperToggleFinished { enabling, result }) => {
                match result {
                    Ok(()) => {
                        state.last_error = None;
                        state.passwordless_enabled = is_helper_available();
                        let note = if enabling {
                            "Passwordless Connect enabled"
                        } else {
                            "Passwordless Connect disabled"
                        };
                        send_notification("MyVPN", note);
                    }
                    Err(ElevateError::Cancelled) => {
                        state.last_error = Some("Authentication canceled".to_owned());
                    }
                    Err(ElevateError::Failed(msg)) => {
                        let label = if enabling {
                            "Enable Passwordless Connect"
                        } else {
                            "Disable Passwordless Connect"
                        };
                        let summary = format!("{label} failed: {msg}");
                        send_notification("MyVPN", &summary);
                        state.last_error = Some(summary);
                    }
                }
                push_ui_state(&webview, &state);
            }

            Event::UserEvent(UserEvent::ActionFinished {
                action_label,
                result,
                quit_after,
            }) => {
                state.busy = None;
                match result {
                    Ok(()) => {
                        state.last_error = None;
                    }
                    Err(ElevateError::Cancelled) => {
                        state.last_error = Some("Authentication canceled".to_owned());
                    }
                    Err(ElevateError::Failed(msg)) => {
                        let summary = format!("{action_label} failed: {msg}");
                        send_notification("MyVPN", &summary);
                        state.last_error = Some(summary);
                    }
                }

                if quit_after && state.last_error.is_none() {
                    *control_flow = ControlFlow::Exit;
                    return;
                }

                let (profiles, active_tunnel, passwordless_enabled) = read_local_snapshot();
                state.profiles = profiles;
                state.active_tunnel = active_tunnel;
                state.passwordless_enabled = passwordless_enabled;
                state.reconcile_selected_profile();
                state.update_telemetry(Instant::now());

                if state.should_refresh_public_ip() {
                    state.public_ip = PublicIpState::Fetching;
                    spawn_public_ip_lookup(proxy.clone());
                }

                sync_all(
                    tray_icon.as_ref(),
                    &webview,
                    &state,
                    &mut last_icon_kind,
                    &mut last_ctx_connected,
                );
            }

            _ => {}
        }
    });
}

fn hide_popover(window: &Window, visible: &mut bool, last_hidden_at: &mut Option<Instant>) {
    window.set_visible(false);
    *visible = false;
    *last_hidden_at = Some(Instant::now());
}

fn position_popover_under_tray(window: &Window, rect: Rect) {
    let scale = window.scale_factor();
    let pop_w_phys = POPOVER_WIDTH * scale;
    let margin_phys = 8.0 * scale;

    let mut x = rect.position.x + (f64::from(rect.size.width) / 2.0) - (pop_w_phys / 2.0);
    let y = rect.position.y + f64::from(rect.size.height) + (2.0 * scale);

    // Clamp horizontally within the active monitor so the popover never clips off-screen.
    if let Some(monitor) = window
        .current_monitor()
        .or_else(|| window.primary_monitor())
    {
        let mon_pos = monitor.position();
        let mon_size = monitor.size();
        let min_x = f64::from(mon_pos.x) + margin_phys;
        let max_x = f64::from(mon_pos.x) + f64::from(mon_size.width) - pop_w_phys - margin_phys;
        if max_x >= min_x {
            x = x.clamp(min_x, max_x);
        }
    }

    window.set_outer_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
}

fn trigger_connect(state: &mut AppState, target: String, proxy: &EventLoopProxy<UserEvent>) {
    state.busy = Some(BusyAction::Connecting(target.clone()));
    state.last_error = None;
    let proxy = proxy.clone();
    thread::spawn(move || {
        let result = connect_profile(&target);
        let _ = proxy.send_event(UserEvent::ActionFinished {
            action_label: format!("Connect '{target}'"),
            result,
            quit_after: false,
        });
    });
}

fn trigger_disconnect(
    state: &mut AppState,
    active: String,
    quit_after: bool,
    proxy: &EventLoopProxy<UserEvent>,
) {
    state.busy = Some(BusyAction::Disconnecting(active.clone()));
    state.last_error = None;
    let proxy = proxy.clone();
    thread::spawn(move || {
        let result = disconnect_profile(&active);
        let _ = proxy.send_event(UserEvent::ActionFinished {
            action_label: format!("Disconnect '{active}'"),
            result,
            quit_after,
        });
    });
}

fn trigger_switch(
    state: &mut AppState,
    from: String,
    to: String,
    proxy: &EventLoopProxy<UserEvent>,
) {
    state.busy = Some(BusyAction::Switching {
        from: from.clone(),
        to: to.clone(),
    });
    state.last_error = None;
    let proxy = proxy.clone();
    thread::spawn(move || {
        let result = switch_profile(&from, &to);
        let _ = proxy.send_event(UserEvent::ActionFinished {
            action_label: format!("Switch to '{to}'"),
            result,
            quit_after: false,
        });
    });
}

fn handle_quit_disconnect(
    state: &mut AppState,
    proxy: &EventLoopProxy<UserEvent>,
    control_flow: &mut ControlFlow,
) {
    if let Some(active) = state.active_profile_name().map(ToOwned::to_owned) {
        if state.busy.is_some() {
            return;
        }
        trigger_disconnect(state, active, true, proxy);
    } else {
        *control_flow = ControlFlow::Exit;
    }
}

/// Runs a native macOS modal dialog cleanly in front of an `LSUIElement` / always-on-top
/// popover by temporarily lowering `always_on_top` and activating focus, then restoring it.
fn with_modal_dialog<T, F: FnOnce() -> T>(
    window: &Window,
    popover_visible: bool,
    dialog_open: &mut bool,
    f: F,
) -> T {
    *dialog_open = true;
    window.set_always_on_top(false);
    window.set_focus();
    let result = f();
    window.set_always_on_top(true);
    if popover_visible {
        window.set_visible(true);
        window.set_focus();
    }
    *dialog_open = false;
    result
}

fn handle_import_profile(
    window: &Window,
    popover_visible: bool,
    state: &mut AppState,
    settings_store: Option<&SettingsStore>,
    dialog_open: &mut bool,
) {
    let picked = with_modal_dialog(window, popover_visible, dialog_open, || {
        FileDialog::new()
            .set_title("Import WireGuard Configuration")
            .add_filter("WireGuard Config", &["conf"])
            .pick_file()
    });

    let Some(path) = picked else {
        return;
    };

    let store = match ProfileStore::default_store() {
        Ok(s) => s,
        Err(err) => {
            state.last_error = Some(format!("Import failed: {err}"));
            return;
        }
    };

    match import_client_conf(&store, &path) {
        Ok(summary) => {
            state.last_error = None;
            if let Ok(profiles) = store.list_profiles() {
                state.profiles = profiles;
            }
            if state.active_tunnel.is_none() {
                state.selected_profile = Some(summary.name.clone());
                state.settings.last_profile = Some(summary.name.clone());
                if let Some(s_store) = settings_store {
                    let _ = s_store.save(&state.settings);
                }
            }
            send_notification("MyVPN", &format!("Imported profile '{}'", summary.name));
        }
        Err(err) => {
            let msg = format!("Invalid config: {err}");
            state.last_error = Some(msg.clone());
            send_notification("MyVPN", &msg);
        }
    }
}

fn handle_remove_profile(
    window: &Window,
    popover_visible: bool,
    profile_name: &str,
    state: &mut AppState,
    settings_store: Option<&SettingsStore>,
    dialog_open: &mut bool,
) {
    if state.active_profile_name() == Some(profile_name) {
        state.last_error = Some(format!("Disconnect '{profile_name}' before removing it."));
        return;
    }

    let confirmed = with_modal_dialog(window, popover_visible, dialog_open, || {
        MessageDialog::new()
            .set_level(MessageLevel::Warning)
            .set_title("Remove WireGuard Profile?")
            .set_description(format!(
                "Remove profile '{profile_name}' from ~/.config/myvpn/profiles/?"
            ))
            .set_buttons(MessageButtons::YesNo)
            .show()
            == MessageDialogResult::Yes
    });

    if !confirmed {
        return;
    }

    let store = match ProfileStore::default_store() {
        Ok(s) => s,
        Err(err) => {
            state.last_error = Some(format!("Remove failed: {err}"));
            return;
        }
    };

    match remove_stored_profile(&store, profile_name, state.active_profile_name()) {
        Ok(()) => {
            state.last_error = None;
            if let Ok(profiles) = store.list_profiles() {
                state.profiles = profiles;
            }
            if state.selected_profile.as_deref() == Some(profile_name) {
                state.selected_profile = None;
            }
            if state.settings.last_profile.as_deref() == Some(profile_name) {
                state.settings.last_profile = None;
            }
            state.reconcile_selected_profile();
            if let Some(ref sel) = state.selected_profile {
                state.settings.last_profile = Some(sel.clone());
            }
            if let Some(s_store) = settings_store {
                let _ = s_store.save(&state.settings);
            }
            send_notification("MyVPN", &format!("Removed profile '{profile_name}'"));
        }
        Err(err) => {
            state.last_error = Some(format!("Remove failed: {err}"));
        }
    }
}

fn build_context_menu(is_connected: bool) -> Menu {
    let menu = Menu::new();
    let import_item = MenuItem::with_id(
        MenuId::new(ID_CTX_IMPORT),
        "Import Profile (.conf)...",
        true,
        None,
    );
    let _ = menu.append(&import_item);
    let _ = menu.append(&PredefinedMenuItem::separator());

    if is_connected {
        let quit_disc = MenuItem::with_id(
            MenuId::new(ID_CTX_QUIT_DISCONNECT),
            "Quit & Disconnect",
            true,
            None,
        );
        let quit_keep = MenuItem::with_id(
            MenuId::new(ID_CTX_QUIT_KEEP),
            "Quit (Keep VPN Running)",
            true,
            None,
        );
        let _ = menu.append(&quit_disc);
        let _ = menu.append(&quit_keep);
    } else {
        let quit_item = MenuItem::with_id(
            MenuId::new(ID_CTX_QUIT_DISCONNECT),
            "Quit MyVPN",
            true,
            None,
        );
        let _ = menu.append(&quit_item);
    }
    menu
}

fn sync_all(
    tray: Option<&TrayIcon>,
    webview: &WebView,
    state: &AppState,
    last_icon_kind: &mut Option<IconKind>,
    last_ctx_connected: &mut Option<bool>,
) {
    if let Some(tray) = tray {
        let kind = state.icon_kind();
        if *last_icon_kind != Some(kind) {
            if let Ok(icon) = build_icon(kind) {
                let _ = tray.set_icon_with_as_template(Some(icon), true);
            }
            let _ = tray.set_tooltip(Some(state.tooltip()));
            *last_icon_kind = Some(kind);
        }

        let is_connected = state.active_tunnel.is_some();
        if *last_ctx_connected != Some(is_connected) {
            let ctx_menu = build_context_menu(is_connected);
            tray.set_menu(Some(Box::new(ctx_menu)));
            let _ = tray.set_tooltip(Some(state.tooltip()));
            *last_ctx_connected = Some(is_connected);
        }
    }

    push_ui_state(webview, state);
}

fn push_ui_state(webview: &WebView, state: &AppState) {
    let snapshot = state.to_ui_snapshot(unix_now_secs());
    if let Ok(json) = serde_json::to_string(&snapshot) {
        let script = format!("window.__MYVPN_UPDATE__ && window.__MYVPN_UPDATE__({json});");
        let _ = webview.evaluate_script(&script);
    }
}

fn spawn_poller(proxy: EventLoopProxy<UserEvent>) {
    thread::spawn(move || {
        loop {
            thread::sleep(POLL_INTERVAL);
            let (profiles, active_tunnel, passwordless_enabled) = read_local_snapshot();
            if proxy
                .send_event(UserEvent::PollSnapshot {
                    profiles,
                    active_tunnel,
                    passwordless_enabled,
                    polled_at: Instant::now(),
                })
                .is_err()
            {
                break;
            }
        }
    });
}

fn spawn_public_ip_lookup(proxy: EventLoopProxy<UserEvent>) {
    thread::spawn(move || {
        let res = fetch_public_ip().map_err(|e| e.to_string());
        let _ = proxy.send_event(UserEvent::PublicIpResult(res));
    });
}

fn read_local_snapshot() -> (Vec<ProfileSummary>, Option<TunnelStatus>, bool) {
    let profiles = ProfileStore::default_store()
        .and_then(|s| s.list_profiles())
        .unwrap_or_default();

    let active_tunnel = BoringTunController::default_controller()
        .and_then(|c| c.status())
        .ok()
        .and_then(|mut list| {
            if list.is_empty() {
                None
            } else {
                Some(list.remove(0))
            }
        });

    let passwordless_enabled = is_helper_available();

    (profiles, active_tunnel, passwordless_enabled)
}
