use connect_core::{EndpointStatus, NetworkMode, ProbeEndpoint, RoundTripReport};
use std::sync::Arc;
use tokio::sync::Mutex;
#[cfg(all(feature = "android-owner-qualification", not(debug_assertions)))]
compile_error!("Android owner qualification is disabled outside debug builds");
mod access;
mod activity;
mod airshield;
#[cfg(all(target_os = "android", feature = "android-owner-qualification"))]
mod android_owner;
mod client_admin;
mod client_requests;
mod consumer;
mod desktop;
mod diagnostics;
mod downloads;
mod host_admin;
mod lifecycle;
#[cfg(any(
    test,
    all(target_os = "android", feature = "android-owner-qualification")
))]
mod phone_lifecycle;
mod picking;
mod resources;
mod sends;
mod services;
mod waits;
mod workflow;

#[derive(Default)]
struct AppState(Mutex<Option<Arc<ProbeEndpoint>>>);

#[tauri::command]
async fn start_endpoint(
    mode: NetworkMode,
    state: tauri::State<'_, AppState>,
) -> Result<EndpointStatus, String> {
    let mut slot = state.0.lock().await;
    if slot.is_some() {
        return Err("Stop the running endpoint first".into());
    }
    let endpoint = Arc::new(
        ProbeEndpoint::bind(mode)
            .await
            .map_err(|e| format!("{e:#}"))?,
    );
    let status = endpoint.status().map_err(|e| format!("{e:#}"))?;
    *slot = Some(endpoint);
    Ok(status)
}

#[tauri::command]
async fn endpoint_status(
    state: tauri::State<'_, AppState>,
) -> Result<Option<EndpointStatus>, String> {
    state
        .0
        .lock()
        .await
        .as_ref()
        .map(|endpoint| endpoint.status().map_err(|e| format!("{e:#}")))
        .transpose()
}

#[tauri::command]
async fn stop_endpoint(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let endpoint = state.0.lock().await.take();
    if let Some(endpoint) = endpoint {
        endpoint.close().await;
    }
    Ok(())
}

#[tauri::command]
async fn send_probe(
    ticket: String,
    message: String,
    state: tauri::State<'_, AppState>,
) -> Result<RoundTripReport, String> {
    let endpoint = state
        .0
        .lock()
        .await
        .clone()
        .ok_or("Start this device first")?;
    endpoint
        .round_trip(&ticket, &message)
        .await
        .map_err(|e| format!("{e:#}"))
}

/// Desktop journey tests on Windows only: Edge WebDriver passes its debugging
/// arguments in `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, but the WebView2
/// options wry always sets take precedence, so the driver never finds the app.
/// The test build adds them to wry's own arguments. Release builds cannot
/// contain this: it needs a debug build and the `webdriver` feature.
#[cfg(all(windows, debug_assertions, feature = "webdriver"))]
fn webdriver_context(mut context: tauri::Context<tauri::Wry>) -> tauri::Context<tauri::Wry> {
    if let Ok(driver) = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") {
        for window in &mut context.config_mut().app.windows {
            window.additional_browser_args = Some(format!(
                "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection {driver}"
            ));
        }
    }
    context
}
#[cfg(not(all(windows, debug_assertions, feature = "webdriver")))]
fn webdriver_context(context: tauri::Context<tauri::Wry>) -> tauri::Context<tauri::Wry> {
    context
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(all(target_os = "android", feature = "android-owner-qualification"))]
    let builder = builder.plugin(android_owner::init());
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_opener::init());
    #[cfg(mobile)]
    let builder = builder.plugin(tauri_plugin_view::init());
    #[cfg(windows)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| {
        use tauri::Manager;
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    }));
    builder
        .plugin(tauri_plugin_deep_link::init())
        .manage(AppState::default())
        .manage(host_admin::HostAdminState::default())
        .setup(|app| {
            #[cfg(all(target_os = "android", feature = "android-owner-qualification"))]
            {
                use tauri::Manager;
                diagnostics::start(&app.path().app_cache_dir()?.join("connect-diagnostics"));
            }
            desktop::setup(app)?;
            workflow::setup(app)?;
            downloads::setup(app)?;
            sends::setup(app)?;
            services::setup(app);
            Ok(())
        })
        .invoke_handler(phone_commands(tauri::generate_handler![
            start_endpoint,
            endpoint_status,
            stop_endpoint,
            send_probe,
            workflow::network_status,
            airshield::airshield_availability,
            airshield::airshield_snapshot,
            host_admin::host_admin_status,
            host_admin::host_admin_review,
            host_admin::host_admin_commit,
            host_admin::host_admin_check,
            client_admin::client_admin_status,
            client_admin::client_admin_check,
            client_requests::client_requests_status,
            client_requests::client_requests_check,
            workflow::network_create,
            workflow::network_reopen,
            workflow::network_attach,
            workflow::recovery_create,
            workflow::recovery_restore,
            consumer::pair_cancel,
            consumer::home_status,
            lifecycle::disconnect_network,
            lifecycle::reconnect_network,
            lifecycle::leave_network,
            consumer::pair_begin,
            consumer::pair_approve,
            consumer::pair_reject,
            consumer::pair_join,
            services::share_service,
            services::get_access_policy,
            access::get_resource_capabilities,
            access::operation_registry,
            access::review_access_policy,
            access::commit_access_policy,
            access::access_workflow_status,
            access::cancel_access_review,
            activity::get_access_activity,
            activity::get_activity_record,
            activity::check_activity_record,
            activity::export_activity_record,
            services::open_service,
            services::service_connections,
            services::close_service,
            services::launch_service,
            consumer::share_folder,
            consumer::share_file,
            consumer::browse_received,
            consumer::export_received,
            consumer::share_invitation,
            consumer::system_insets,
            consumer::receive_files,
            consumer::show_received_folder,
            sends::send_file,
            sends::send_status,
            sends::cancel_send,
            sends::resume_send,
            sends::discard_send,
            consumer::stop_sharing,
            consumer::browse_files,
            waits::cancel_wait,
            consumer::open_file,
            downloads::download_file,
            downloads::resume_download,
            downloads::discard_download,
            downloads::download_status,
            downloads::cancel_download,
            downloads::open_download,
            downloads::save_download,
            consumer::check_connection,
            consumer::check_network,
            consumer::select_device,
            consumer::forget_device,
            consumer::remove_device,
            consumer::ask_close,
            consumer::set_network_connection,
            consumer::set_device_local_only,
            desktop::device_status,
            desktop::device_prepare,
            desktop::device_enroll,
            desktop::device_configure_sharing,
            desktop::device_read,
            desktop::device_start,
            desktop::device_use_bridge,
            desktop::device_use_local_authority,
            desktop::device_stop,
            desktop::device_refresh,
            desktop::device_send
        ]))
        .build(webdriver_context(tauri::generate_context!()))
        .expect("Connect could not start")
        .run(|_app, _event| {
            #[cfg(all(target_os = "android", feature = "android-owner-qualification"))]
            if let tauri::RunEvent::WindowEvent { event, .. } = &_event {
                use phone_lifecycle::LIFECYCLE;
                match event {
                    tauri::WindowEvent::Suspended => {
                        diagnostics::note("screen", "left");
                        LIFECYCLE.suspended(std::time::Instant::now());
                    }
                    tauri::WindowEvent::Resumed => {
                        diagnostics::note("screen", "returned");
                        LIFECYCLE.resumed();
                    }
                    _ => {}
                }
            }
        });
}

/// On a phone that runs the network, actions wait while it reopens after Connect
/// returns to the screen. Elsewhere the handler is unchanged.
fn phone_commands<R: tauri::Runtime>(
    handler: impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static,
) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    #[cfg(all(target_os = "android", feature = "android-owner-qualification"))]
    let handler = phone_lifecycle::waiting_for_reopen(handler);
    handler
}
