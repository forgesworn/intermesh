#![forbid(unsafe_code)]

use std::path::Path;

use intermesh_core::model::hex_encode;

use crate::config::Config;
use crate::connectors::{meshcore, meshtastic, nostr, now_secs};
use crate::state::StateStore;

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub ok: bool,
    pub lines: Vec<String>,
}

impl CheckReport {
    pub fn print(&self) {
        for line in &self.lines {
            println!("{line}");
        }
    }
}

/// Validates config, state permissions, serial device access, radio handshakes, and Nostr relays.
pub async fn run_check(config_path: &Path) -> CheckReport {
    let mut ok = true;
    let mut lines = Vec::new();

    let cfg = match Config::load_file(config_path) {
        Ok(cfg) => {
            lines.push(format!("[PASS] config: valid ({})", config_path.display()));
            cfg
        }
        Err(err) => {
            lines.push(format!("[FAIL] config: {err}"));
            return CheckReport { ok: false, lines };
        }
    };

    match StateStore::open(cfg.bridge.state_file.clone()) {
        Ok(_) => {
            let desc = cfg
                .bridge
                .state_file
                .as_ref()
                .map_or_else(|| "in-memory only".into(), |p| p.display().to_string());
            lines.push(format!("[PASS] state: ready ({desc})"));
        }
        Err(err) => {
            ok = false;
            lines.push(format!("[FAIL] state: {err}"));
        }
    }

    if let Some(mt) = &cfg.meshtastic {
        if let Some(serial) = &mt.serial {
            if !Path::new(serial).exists() {
                ok = false;
                lines.push(format!(
                    "[FAIL] meshtastic: serial device '{serial}' not found ({})",
                    serial_hint()
                ));
            } else {
                match meshtastic::probe(mt).await {
                    Ok(info) => lines.push(format!(
                        "[PASS] meshtastic: node !{:08x} fw={}",
                        info.my_node_num,
                        info.firmware_version.as_deref().unwrap_or("unknown")
                    )),
                    Err(err) => {
                        ok = false;
                        lines.push(format!("[FAIL] meshtastic: {err} ({})", serial_hint()));
                    }
                }
            }
        } else {
            match meshtastic::probe(mt).await {
                Ok(info) => lines.push(format!(
                    "[PASS] meshtastic: node !{:08x} fw={}",
                    info.my_node_num,
                    info.firmware_version.as_deref().unwrap_or("unknown")
                )),
                Err(err) => {
                    ok = false;
                    lines.push(format!("[FAIL] meshtastic: {err}"));
                }
            }
        }
    }

    if let Some(mc) = &cfg.meshcore {
        let probe_res = if let Some(serial) = &mc.serial {
            if !Path::new(serial).exists() {
                Err(format!(
                    "serial device '{serial}' not found ({})",
                    serial_hint()
                ))
            } else {
                meshcore::probe(mc)
                    .await
                    .map_err(|err| format!("{err} ({})", serial_hint()))
            }
        } else {
            meshcore::probe(mc).await
        };

        match probe_res {
            Ok(info) => {
                lines.push(format_meshcore_probe(&info));
                if let Some(max_ch) = info.max_channels {
                    for route in &cfg.channel_routes {
                        if route.meshcore_channel >= max_ch {
                            ok = false;
                            lines.push(format!(
                                "[FAIL] meshcore: channel route '{}' uses meshcore_channel {} but radio reports max_channels={max_ch}",
                                route.name, route.meshcore_channel
                            ));
                        }
                    }
                }
            }
            Err(err) => {
                ok = false;
                lines.push(format!("[FAIL] meshcore: {err}"));
            }
        }
    }

    if let Some(ncfg) = &cfg.nostr {
        let _ = now_secs();
        match nostr::probe(ncfg).await {
            Ok(info) => lines.push(format!(
                "[PASS] nostr: identity={} relays_ok={}",
                info.npub,
                info.relays_ok.len()
            )),
            Err(err) => {
                ok = false;
                lines.push(format!("[FAIL] nostr: {err}"));
            }
        }
    }

    CheckReport { ok, lines }
}

fn format_meshcore_probe(info: &meshcore::MeshcoreProbe) -> String {
    let max_ch = info
        .max_channels
        .map_or_else(|| "unknown".into(), |v| v.to_string());
    format!(
        "[PASS] meshcore: name='{}' prefix={} fw={:?} ver={} max_channels={max_ch} contacts={}",
        info.name,
        hex_encode(&info.pubkey[..6]),
        info.fw_ver,
        info.version.as_deref().unwrap_or("unknown"),
        info.contacts
    )
}

fn serial_hint() -> &'static str {
    if cfg!(target_os = "linux") {
        "check USB cable and ensure user is in the 'dialout' group"
    } else {
        "check USB data cable, /dev/cu.* path, and close any other serial client"
    }
}
