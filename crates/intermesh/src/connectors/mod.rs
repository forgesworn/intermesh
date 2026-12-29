#![forbid(unsafe_code)]

pub mod kithmoot;
pub mod meshcore;
pub mod meshtastic;
pub mod nostr;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::LogFormat;

#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[must_use]
pub fn now_secs() -> u64 {
    now_ms() / 1000
}

pub fn log_event(format: LogFormat, level: &str, event: &str, detail: &str) {
    let ts = now_secs();
    match format {
        LogFormat::Text => eprintln!("[{ts}] {level} {event}: {detail}"),
        LogFormat::Json => {
            let line = serde_json::json!({
                "ts": ts,
                "level": level,
                "event": event,
                "detail": detail,
            });
            eprintln!("{line}");
        }
    }
}
