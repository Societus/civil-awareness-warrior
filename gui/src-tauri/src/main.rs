// Tauri entry: window close-to-tray wiring + tray menu (Show / Settings… /
// Pause / Quit).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod contributor;
mod hardware;
mod operator_bridge;
mod settings;
mod sidecar;
mod tray_status;
mod update;
mod web_auth;
mod web_dashboard;

use std::sync::Arc;

use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager, WindowEvent};

fn main() {
    tauri::Builder::default()
        // "Can I AI?" advisor links open in the system browser through the
        // opener plugin; the capability scopes it to huggingface.co and
        // github.com (capabilities/default.json). No other URL can be opened.
        .plugin(tauri_plugin_opener::init())
        // Launch-at-login (card t_f9279e25): the plugin owns the OS entry —
        // HKCU Run value (Windows), XDG autostart .desktop (Linux,
        // AppImage-aware), ~/Library/LaunchAgents LaunchAgent (macOS; the
        // README autostart section covers headless/console-login caveats).
        // No args are passed to the autostarted launch; every call is
        // Rust-side so no webview permission is added.
        //
        // app_name is PINNED instead of defaulting to the productName: the
        // entry's file name / Run-key value / plist Label must stay a
        // stable space-free identifier across display-name changes (the
        // Civil Awareness Warrior rebrand would otherwise rename the OS
        // entry to "Civil Awareness Warrior …" and orphan the old file).
        // macOS launcher stays the builder default (LaunchAgent).
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .app_name("civil-awareness-warrior")
                .build(),
        )
        // Tray "Copy Web Dashboard URL" (WD-1) writes the clipboard from
        // Rust menu-event code; no webview permission is added.
        .plugin(tauri_plugin_clipboard_manager::init())
        // Wake/login tray notification — the Rust-side API posts the OS
        // notification when the machine wakes or the app starts with an
        // update pending (no webview permission; only Rust background code
        // sends).
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let handle = app.handle().clone();

            // App data dir is the work dir: credentials.json, settings.json,
            // staging/, manifests/ all land there (credentials at 0600).
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let settings = settings::load_or_create(&data_dir)?;

            // Launch-at-login startup reconcile: re-apply the persisted
            // intent on EVERY startup instead of trusting the OS entry as
            // found. enable() re-points the entry at the binary actually
            // running (a hand-deleted entry re-registers; a stale entry
            // left by an older path/dev build is corrected); disable() is
            // a cheap no-op when nothing is registered. Failures log and
            // never trap the app — a session that refuses the entry write
            // (headless macOS over ssh, §README) still runs fine when the
            // human starts it.
            {
                use tauri_plugin_autostart::ManagerExt;
                let manager = handle.autolaunch();
                let r = if settings.autostart {
                    manager.enable()
                } else {
                    manager.disable()
                };
                if let Err(e) = r {
                    eprintln!("autostart startup reconcile failed: {e}");
                }
            }
            // AppState behind an Arc: background tasks and the lifecycle
            // tests share it; the tray handlers reach it via managed state.
            let state = Arc::new(contributor::AppState::new(
                data_dir,
                settings,
                Some(handle.clone()),
            ));
            app.manage(state.clone());

            // Web dashboard listener (WD-1): provisions its managed runtime
            // state synchronously (so the tray menu below shows the right
            // item state), then binds 127.0.0.1:<port> asynchronously. OFF
            // by default; failures log loudly and never trap the app.
            web_dashboard::launch(&handle, state.clone());

            // Content update system (UPD-C): reap the previous content after
            // a clean run, re-emit any pending notice, and schedule the
            // startup + daily check. Nothing here blocks startup — the first
            // fetch happens off the startup path, after the tray exists.
            update::init(&handle);

            // Tray menu: Show / Settings… / Web dashboard / Pause / Quit —
            // ONE builder, shared with the Pause⇄Resume rebuild.
            let menu = contributor::build_tray_menu(&handle)?;

            // TRAY-STATUS: click-gate state shared by the tray event
            // handler and the debounced popup-toggle task.
            app.manage(Arc::new(tray_status::TrayClickGate::default()));

            TrayIconBuilder::with_id(contributor::TRAY_ID)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Civil Awareness Warrior")
                .icon(
                    handle
                        .default_window_icon()
                        .cloned()
                        .expect("bundle icon missing in tauri.conf.json"),
                )
                // TRAY-STATUS: left click toggles the mini status popup,
                // left double click shows the main window; right click
                // keeps the menu.
                .on_tray_icon_event({
                    let handle = handle.clone();
                    move |_tray, event| tray_status::handle_tray_event(&handle, &event)
                })
                .on_menu_event(|app_handle, event| match event.id().as_ref() {
                    "show" => {
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "settings" => {
                        // Settings… shows the window (it may be hidden in
                        // the tray) and tells the webview to open the
                        // settings dialog.
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                        let _ = app_handle.emit("lh-settings", ());
                    }
                    "webdash" => web_dashboard::copy_dashboard_url(app_handle),
                    "pause" => contributor::toggle_pause(app_handle),
                    "quit" => contributor::graceful_shutdown_and_exit(app_handle),
                    _ => {}
                })
                .build(&handle)?;

            // TRAY-STATUS: the hidden mini status popup — the left-click
            // target.
            tray_status::create_popup_window(&handle);

            contributor::start_background_tasks(&state);

            // First coordinator health probe off the startup path.
            tauri::async_runtime::spawn({
                let s = state.clone();
                async move {
                    contributor::poll_health(&s).await;
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Minimize-to-tray: the close button hides the window; the app
            // (and any active contributor loop) keeps running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            contributor::get_status,
            contributor::start_contributor,
            contributor::pause_contributor,
            contributor::resume_contributor,
            contributor::register_client,
            contributor::unregister_identity,
            contributor::check_coordinator,
            contributor::get_settings_view,
            contributor::save_settings,
            contributor::community_stats,
            contributor::download_local_model,
            contributor::delete_local_model,
            contributor::check_local_model,
            contributor::check_binary_update,
            contributor::install_binary_update,
            contributor::remove_installed_binary,
            web_dashboard::start_key_registration,
            web_dashboard::list_webauthn_keys,
            web_dashboard::remove_webauthn_key,
            hardware::check_hardware,
            contributor::quit_app,
            tray_status::tray_summary,
            tray_status::tray_toggle_run,
            update::check_for_updates,
            update::get_update_notice,
            update::ack_update_notice,
            update::get_update_status
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| {
            // Backstop for every shutdown route: whatever quit path fired
            // (tray Quit, window exit, ExitRequested from handle.exit), a
            // live sidecar child must never survive the app. graceful_shutdown
            // already stops it; this covers routes that skip it.
            if let tauri::RunEvent::ExitRequested { .. } = event {
                contributor::emergency_kill_sidecar(app_handle);
            }
            // A run that ends through the app's exit path was a clean run:
            // the previous content directory may go at the next start
            // (plan §3.7). A crash never marks one, so a bad update always
            // leaves its predecessor on disk.
            if let tauri::RunEvent::Exit = event {
                update::mark_clean_run(app_handle);
            }
        });
}
