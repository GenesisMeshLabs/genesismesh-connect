//! Explicit local monitoring only. Neither command accepts paths, URLs or secrets.
use serde::Serialize;

static READING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Serialize)]
pub struct Availability {
    available: bool,
    reason: Option<&'static str>,
}

#[tauri::command]
pub fn airshield_availability() -> Availability {
    Availability {
        available: cfg!(windows),
        reason: if cfg!(windows) {
            None
        } else {
            Some(
                "Open Connect on the Windows computer running AirShield to read its local monitoring.",
            )
        },
    }
}

/// Invoked only by the owner's explicit Read/Refresh action in the AirShield view.
/// Opening the view performs no credential or network access. A single snapshot
/// uses only the fixed read endpoints, and the token never crosses IPC.
#[tauri::command]
pub async fn airshield_snapshot() -> Result<connect_core::airshield::Snapshot, String> {
    let _reading = READING.try_lock().map_err(|_| {
        "An AirShield read is already in progress. Wait a moment, then try again.".to_owned()
    })?;
    let token =
        tokio::task::spawn_blocking(connect_core::airshield_credential::read_current_user_token)
            .await
            .map_err(|_| "The local AirShield credential could not be read.".to_owned())?
            .map_err(str::to_owned)?;
    connect_core::airshield::read_snapshot(&token)
        .await
        .map_err(|e| e.to_string())
}
