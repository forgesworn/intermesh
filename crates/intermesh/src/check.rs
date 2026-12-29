#![forbid(unsafe_code)]

use std::path::Path;

use intermesh_core::model::hex_encode;

use crate::config::Config;
use crate::connectors::{kithmoot, meshcore, meshtastic, nostr, now_secs};
use crate::state::StateStore;

#[derive(Debug, Clone, serde::Serialize)]
pub struct CheckReport {
    pub ok: bool,
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
    pub meshtastic: Option<meshtastic::MeshtasticProbe>,
    pub meshcore: Option<meshcore::MeshcoreProbe>,
    pub nostr: Option<nostr::NostrProbe>,
    pub kithmoot: Option<kithmoot::KithMootProbe>,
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
    run_check_with_options(config_path, false).await
}

/// Validates config and connected transports with optional verbose peer roster output.
pub async fn run_check_with_options(config_path: &Path, verbose: bool) -> CheckReport {
    let mut ok = true;
    let mut lines = Vec::new();
    let mut warnings = Vec::new();
    let mut mt_probe = None;
    let mut mc_probe = None;
    let mut nostr_probe = None;
    let mut km_probe = None;

    let cfg = match Config::load_file(config_path) {
        Ok(cfg) => {
            lines.push(format!("[PASS] config: valid ({})", config_path.display()));
            cfg
        }
        Err(err) => {
            lines.push(format!("[FAIL] config: {err}"));
            return CheckReport {
                ok: false,
                lines,
                warnings,
                meshtastic: None,
                meshcore: None,
                nostr: None,
                kithmoot: None,
            };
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
        let probe_res = if let Some(serial) = &mt.serial {
            if !Path::new(serial).exists() {
                Err(format!(
                    "serial device '{serial}' not found ({})",
                    serial_hint()
                ))
            } else {
                meshtastic::probe(mt)
                    .await
                    .map_err(|err| format!("{err} ({})", serial_hint()))
            }
        } else {
            meshtastic::probe(mt).await
        };
        match probe_res {
            Ok(info) => {
                lines.push(format!(
                    "[PASS] meshtastic: node {} fw={} nodes={}",
                    info.node_id,
                    info.firmware_version.as_deref().unwrap_or("unknown"),
                    info.nodes.len()
                ));
                if verbose {
                    for node in &info.nodes {
                        lines.push(format!(
                            "[INFO] meshtastic node: {} short='{}' long='{}'",
                            node.node_id, node.short_name, node.long_name
                        ));
                    }
                }
                mt_probe = Some(info);
            }
            Err(err) => {
                ok = false;
                lines.push(format!("[FAIL] meshtastic: {err}"));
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
                let (_, _) = warn_missing_meshcore_contacts(&cfg, &info, &mut lines, &mut warnings);
                if verbose {
                    for contact in &info.contacts {
                        lines.push(format!(
                            "[INFO] meshcore contact: prefix={} name='{}'",
                            contact.pubkey_prefix, contact.name
                        ));
                    }
                }
                mc_probe = Some(info);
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
            Ok(info) => {
                lines.push(format!(
                    "[PASS] nostr: identity={} relays_ok={} nip42_auth={}",
                    info.npub,
                    info.relays_ok.len(),
                    info.nip42_authed_relays.len()
                ));
                nostr_probe = Some(info);
            }
            Err(err) => {
                ok = false;
                lines.push(format!("[FAIL] nostr: {err}"));
            }
        }
    }

    if let Some(km) = &cfg.kithmoot {
        match kithmoot::probe(km) {
            Ok(info) => {
                lines.push(format!(
                    "[PASS] kithmoot: command='{}' link_configured={}",
                    info.command, info.link_configured
                ));
                km_probe = Some(info);
            }
            Err(err) => {
                ok = false;
                lines.push(format!("[FAIL] kithmoot: {err}"));
            }
        }
    }

    CheckReport {
        ok,
        lines,
        warnings,
        meshtastic: mt_probe,
        meshcore: mc_probe,
        nostr: nostr_probe,
        kithmoot: km_probe,
    }
}

fn warn_missing_meshcore_contacts(
    cfg: &Config,
    info: &meshcore::MeshcoreProbe,
    lines: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> (usize, usize) {
    let mut checked = 0usize;
    let mut missing = 0usize;
    let mut check_prefix = |kind: &str,
                            name: &str,
                            mc_prefix: Option<[u8; 6]>,
                            mc_full: Option<[u8; 32]>| {
        let prefix = if let Some(p) = mc_prefix {
            hex_encode(&p)
        } else if let Some(full) = mc_full {
            hex_encode(&full[..6])
        } else {
            return;
        };
        checked += 1;
        if !info.contacts.iter().any(|c| c.pubkey_prefix == prefix) {
            missing += 1;
            let msg = format!(
                "meshcore: {kind} '{name}' prefix {prefix} not found in companion contact list (outbound DMs require peer contact first)"
            );
            lines.push(format!("[WARN] {msg}"));
            warnings.push(msg);
        }
    };
    if let Ok((direct, _)) = cfg.build_routes() {
        for route in direct {
            check_prefix(
                "direct route",
                &route.name,
                route.meshcore_prefix,
                route.meshcore_pubkey,
            );
        }
    }
    if let Ok(contacts) = cfg.build_contacts() {
        for contact in contacts {
            check_prefix(
                "contact",
                &contact.alias,
                contact.meshcore_prefix,
                contact.meshcore_pubkey,
            );
        }
    }
    (checked, missing)
}

fn format_meshcore_probe(info: &meshcore::MeshcoreProbe) -> String {
    let max_ch = info
        .max_channels
        .map_or_else(|| "unknown".into(), |v| v.to_string());
    let model = info.model.as_deref().unwrap_or("unknown");
    let freq_mhz = f64::from(info.freq_khz) / 1000.0;
    let bw_khz = f64::from(info.bw_hz) / 1000.0;
    format!(
        "[PASS] meshcore: name='{}' prefix={} model='{}' fw={:?} ver={} rf={freq_mhz:.3}MHz/bw={bw_khz:.1}kHz/sf{}/cr{} tx={}/{} max_channels={max_ch} contacts={}",
        info.name,
        info.prefix_hex,
        model,
        info.fw_ver,
        info.version.as_deref().unwrap_or("unknown"),
        info.sf,
        info.cr,
        info.tx_power,
        info.max_tx_power,
        info.contacts.len()
    )
}

fn serial_hint() -> &'static str {
    if cfg!(target_os = "linux") {
        "check USB cable and ensure user is in the 'dialout' group"
    } else {
        "check USB data cable, /dev/cu.* path, and close any other serial client"
    }
}
