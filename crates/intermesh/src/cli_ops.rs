#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;

use intermesh_core::model::Network;

use crate::config::{Config, MeshcoreConfig, MeshtasticConfig};
use crate::connectors::{meshcore, meshtastic, now_ms, now_secs};
use crate::state::StateStore;

#[derive(Debug, Clone, Serialize)]
pub struct PortCandidate {
    pub path: String,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct PortsOutput {
    ports: Vec<PortCandidate>,
}

#[derive(Debug, Clone, Serialize)]
struct StatusReport {
    state_file: String,
    last_nostr_since: Option<u64>,
    routes: StatusRoutes,
    dedup: StatusDedup,
    meshtastic_airtime: Option<StatusAirtime>,
    meshcore_airtime: Option<StatusAirtime>,
}

#[derive(Debug, Clone, Serialize)]
struct StatusRoutes {
    direct: usize,
    channels: usize,
    kithmoot: usize,
}

#[derive(Debug, Clone, Serialize)]
struct StatusDedup {
    total: usize,
    ttl_secs: u64,
    max_entries: usize,
    meshtastic: usize,
    meshcore: usize,
    nostr: usize,
    kithmoot: usize,
}

#[derive(Debug, Clone, Serialize)]
struct StatusAirtime {
    used_ms: u64,
    cap_ms_per_hour: u64,
    percent: f64,
}

#[derive(Clone, Copy)]
enum InitMode {
    Local,
    SoloMt,
    SoloMc,
    CrossCountry,
}

impl InitMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "local" => Some(Self::Local),
            "solo-mt" => Some(Self::SoloMt),
            "solo-mc" => Some(Self::SoloMc),
            "cross-country" => Some(Self::CrossCountry),
            _ => None,
        }
    }
}

/// Lists candidate USB serial paths without opening any device descriptor.
pub fn cmd_ports(args: &[String]) -> ExitCode {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                eprintln!("unknown option '{other}' for 'ports'");
                return ExitCode::from(2);
            }
        }
    }

    let ports = discover_serial_ports();
    if json {
        let out = PortsOutput { ports };
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if ports.is_empty() {
        println!("no candidate USB serial ports found");
    } else {
        for p in ports {
            println!("{:<10} {}", p.kind, p.path);
        }
    }
    ExitCode::SUCCESS
}

#[must_use]
pub fn discover_serial_ports() -> Vec<PortCandidate> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    #[cfg(target_os = "linux")]
    {
        collect_dir_ports(
            Path::new("/dev/serial/by-id"),
            None,
            "by-id",
            &mut seen,
            &mut out,
        );
        collect_dir_ports(
            Path::new("/dev"),
            Some("ttyUSB"),
            "serial",
            &mut seen,
            &mut out,
        );
        collect_dir_ports(
            Path::new("/dev"),
            Some("ttyACM"),
            "serial",
            &mut seen,
            &mut out,
        );
    }

    #[cfg(target_os = "macos")]
    {
        collect_dir_ports(
            Path::new("/dev"),
            Some("cu.usbserial-"),
            "cu",
            &mut seen,
            &mut out,
        );
        collect_dir_ports(
            Path::new("/dev"),
            Some("cu.usbmodem"),
            "cu",
            &mut seen,
            &mut out,
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        for prefix in ["ttyUSB", "ttyACM", "cu.usbserial-", "cu.usbmodem"] {
            collect_dir_ports(
                Path::new("/dev"),
                Some(prefix),
                "serial",
                &mut seen,
                &mut out,
            );
        }
    }

    out
}

fn collect_dir_ports(
    dir: &Path,
    name_prefix: Option<&str>,
    kind: &'static str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<PortCandidate>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let file_name = entry.file_name();
            let name = file_name.to_str()?;
            if let Some(prefix) = name_prefix {
                if !name.starts_with(prefix) {
                    return None;
                }
            }
            Some(entry.path().to_string_lossy().into_owned())
        })
        .collect();
    paths.sort();
    for path in paths {
        if seen.insert(path.clone()) {
            out.push(PortCandidate { path, kind });
        }
    }
}

/// Probes a single Meshtastic or MeshCore radio via serial path or TCP `host:port`.
pub async fn cmd_probe(args: &[String]) -> ExitCode {
    let mut mt_target: Option<String> = None;
    let mut mc_target: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--meshtastic" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing <serial|host> after --meshtastic");
                    return ExitCode::from(2);
                };
                mt_target = Some(v.clone());
                i += 2;
            }
            "--meshcore" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing <serial|host> after --meshcore");
                    return ExitCode::from(2);
                };
                mc_target = Some(v.clone());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => {
                eprintln!("unknown option '{other}' for 'probe'");
                return ExitCode::from(2);
            }
        }
    }

    match (mt_target, mc_target) {
        (Some(target), None) => probe_meshtastic(&target, json).await,
        (None, Some(target)) => probe_meshcore(&target, json).await,
        _ => {
            eprintln!(
                "specify exactly one of --meshtastic <serial|host> or --meshcore <serial|host>"
            );
            ExitCode::from(2)
        }
    }
}

fn split_endpoint(target: &str) -> (Option<String>, Option<String>) {
    if !target.starts_with('/') && target.contains(':') {
        (None, Some(target.to_string()))
    } else {
        (Some(target.to_string()), None)
    }
}

async fn probe_meshtastic(target: &str, json: bool) -> ExitCode {
    let (serial, host) = split_endpoint(target);
    let cfg = MeshtasticConfig {
        serial,
        host,
        ..MeshtasticConfig::default()
    };
    match meshtastic::probe(&cfg).await {
        Ok(info) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).unwrap_or_default()
                );
            } else {
                println!(
                    "meshtastic: node={} fw={} nodes={}",
                    info.node_id,
                    info.firmware_version.as_deref().unwrap_or("unknown"),
                    info.nodes.len()
                );
                for n in &info.nodes {
                    println!(
                        "  {} short='{}' long='{}'",
                        n.node_id, n.short_name, n.long_name
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("probe error: {e}");
            ExitCode::from(1)
        }
    }
}

async fn probe_meshcore(target: &str, json: bool) -> ExitCode {
    let (serial, host) = split_endpoint(target);
    let cfg = MeshcoreConfig {
        serial,
        host,
        ..MeshcoreConfig::default()
    };
    match meshcore::probe(&cfg).await {
        Ok(info) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).unwrap_or_default()
                );
            } else {
                let freq_mhz = f64::from(info.freq_khz) / 1000.0;
                let bw_khz = f64::from(info.bw_hz) / 1000.0;
                println!(
                    "meshcore: name='{}' prefix={} pubkey={}",
                    info.name, info.prefix_hex, info.pubkey_hex
                );
                println!(
                    "  model='{}' fw={:?} ver={} max_channels={:?}",
                    info.model.as_deref().unwrap_or("unknown"),
                    info.fw_ver,
                    info.version.as_deref().unwrap_or("unknown"),
                    info.max_channels
                );
                println!(
                    "  rf={freq_mhz:.3}MHz bw={bw_khz:.1}kHz sf={} cr={} tx={}/{}",
                    info.sf, info.cr, info.tx_power, info.max_tx_power
                );
                println!("  contacts={}", info.contacts.len());
                for c in &info.contacts {
                    println!("    {} name='{}'", c.pubkey_prefix, c.name);
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("probe error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Prints read-only rolling airtime usage and deduplication status for a configured bridge.
pub fn cmd_status(args: &[String]) -> ExitCode {
    let mut config_path: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --config");
                    return ExitCode::from(2);
                };
                config_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => {
                eprintln!("unknown option '{other}' for 'status'");
                return ExitCode::from(2);
            }
        }
    }

    let Some(path) = config_path else {
        eprintln!("expected --config <path>");
        return ExitCode::from(2);
    };
    let cfg = match Config::load_file(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(1);
        }
    };
    let store = match StateStore::open(cfg.bridge.state_file.clone()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("state error: {e}");
            return ExitCode::from(1);
        }
    };

    let now_s = now_secs();
    let now_m = now_ms();
    let dedup_snap = store
        .restore_dedup(
            cfg.bridge.dedup_ttl_secs,
            cfg.bridge.dedup_max_entries,
            now_s,
        )
        .snapshot();
    let mut mt_count = 0usize;
    let mut mc_count = 0usize;
    let mut nostr_count = 0usize;
    let mut km_count = 0usize;
    for entry in &dedup_snap.entries {
        match entry.network {
            Network::Meshtastic => mt_count += 1,
            Network::MeshCore => mc_count += 1,
            Network::Nostr => nostr_count += 1,
            Network::KithMoot => km_count += 1,
        }
    }

    let mt_airtime = cfg.meshtastic.as_ref().map(|mt| {
        let mut ledger = store.state().meshtastic_airtime.clone();
        let used = ledger.used_ms(now_m);
        let pct = (used as f64 / mt.airtime_cap_ms_per_hour as f64) * 100.0;
        StatusAirtime {
            used_ms: used,
            cap_ms_per_hour: mt.airtime_cap_ms_per_hour,
            percent: (pct * 10.0).round() / 10.0,
        }
    });
    let mc_airtime = cfg.meshcore.as_ref().map(|mc| {
        let mut ledger = store.state().meshcore_airtime.clone();
        let used = ledger.used_ms(now_m);
        let pct = (used as f64 / mc.airtime_cap_ms_per_hour as f64) * 100.0;
        StatusAirtime {
            used_ms: used,
            cap_ms_per_hour: mc.airtime_cap_ms_per_hour,
            percent: (pct * 10.0).round() / 10.0,
        }
    });

    let report = StatusReport {
        state_file: cfg
            .bridge
            .state_file
            .as_ref()
            .map_or_else(|| "in-memory only".into(), |p| p.display().to_string()),
        last_nostr_since: store.state().last_nostr_since,
        routes: StatusRoutes {
            direct: cfg.direct_routes.len(),
            channels: cfg.channel_routes.len(),
            kithmoot: cfg.kithmoot_routes.len(),
        },
        dedup: StatusDedup {
            total: dedup_snap.entries.len(),
            ttl_secs: cfg.bridge.dedup_ttl_secs,
            max_entries: cfg.bridge.dedup_max_entries,
            meshtastic: mt_count,
            meshcore: mc_count,
            nostr: nostr_count,
            kithmoot: km_count,
        },
        meshtastic_airtime: mt_airtime,
        meshcore_airtime: mc_airtime,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("state_file: {}", report.state_file);
        println!(
            "routes: direct={} channels={} kithmoot={}",
            report.routes.direct, report.routes.channels, report.routes.kithmoot
        );
        println!(
            "dedup: total={} (mt={}, mc={}, nostr={}, kithmoot={}) ttl={}s max={}",
            report.dedup.total,
            report.dedup.meshtastic,
            report.dedup.meshcore,
            report.dedup.nostr,
            report.dedup.kithmoot,
            report.dedup.ttl_secs,
            report.dedup.max_entries
        );
        if let Some(a) = &report.meshtastic_airtime {
            println!(
                "meshtastic_airtime: {}/{} ms ({:.1}%)",
                a.used_ms, a.cap_ms_per_hour, a.percent
            );
        }
        if let Some(a) = &report.meshcore_airtime {
            println!(
                "meshcore_airtime: {}/{} ms ({:.1}%)",
                a.used_ms, a.cap_ms_per_hour, a.percent
            );
        }
        if let Some(since) = report.last_nostr_since {
            println!("last_nostr_since: {since}");
        }
    }
    ExitCode::SUCCESS
}

/// Generates an owner-only starter configuration file for the requested deployment mode.
pub fn cmd_init(args: &[String]) -> ExitCode {
    let mut mode: Option<InitMode> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut mt_serial: Option<String> = None;
    let mut mt_host: Option<String> = None;
    let mut mc_serial: Option<String> = None;
    let mut mc_host: Option<String> = None;
    let mut relay: Option<String> = None;
    let mut nsec_file: Option<String> = None;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing value after --mode");
                    return ExitCode::from(2);
                };
                mode = InitMode::parse(v);
                if mode.is_none() {
                    eprintln!(
                        "invalid mode '{v}' (expected local, solo-mt, solo-mc, or cross-country)"
                    );
                    return ExitCode::from(2);
                }
                i += 2;
            }
            "--out" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --out");
                    return ExitCode::from(2);
                };
                out_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--mt-serial" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --mt-serial");
                    return ExitCode::from(2);
                };
                mt_serial = Some(v.clone());
                i += 2;
            }
            "--mt-host" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing host after --mt-host");
                    return ExitCode::from(2);
                };
                mt_host = Some(v.clone());
                i += 2;
            }
            "--mc-serial" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --mc-serial");
                    return ExitCode::from(2);
                };
                mc_serial = Some(v.clone());
                i += 2;
            }
            "--mc-host" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing host after --mc-host");
                    return ExitCode::from(2);
                };
                mc_host = Some(v.clone());
                i += 2;
            }
            "--relay" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing URL after --relay");
                    return ExitCode::from(2);
                };
                relay = Some(v.clone());
                i += 2;
            }
            "--nsec-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("missing path after --nsec-file");
                    return ExitCode::from(2);
                };
                nsec_file = Some(v.clone());
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            other => {
                eprintln!("unknown option '{other}' for 'init'");
                return ExitCode::from(2);
            }
        }
    }

    let Some(mode) = mode else {
        eprintln!("--mode <local|solo-mt|solo-mc|cross-country> is required");
        return ExitCode::from(2);
    };
    let Some(out_path) = out_path else {
        eprintln!("--out <path> is required");
        return ExitCode::from(2);
    };
    if mt_serial.is_some() && mt_host.is_some() {
        eprintln!("specify at most one of --mt-serial or --mt-host");
        return ExitCode::from(2);
    }
    if mc_serial.is_some() && mc_host.is_some() {
        eprintln!("specify at most one of --mc-serial or --mc-host");
        return ExitCode::from(2);
    }

    let mt_link = if let Some(h) = mt_host {
        format!("host = \"{h}\"")
    } else {
        let s = mt_serial.unwrap_or_else(|| "/dev/cu.usbserial-0001".to_string());
        format!("serial = \"{s}\"")
    };
    let mc_link = if let Some(h) = mc_host {
        format!("host = \"{h}\"")
    } else {
        let s = mc_serial.unwrap_or_else(|| "/dev/cu.usbmodem101".to_string());
        format!("serial = \"{s}\"")
    };
    let relay_url = relay.unwrap_or_else(|| "wss://relay.example.org".to_string());
    let nsec = nsec_file.unwrap_or_else(|| "~/.config/intermesh/bridge.nsec".to_string());

    let content = match mode {
        InitMode::Local => format!(
            "# intermesh local offline Meshtastic <-> MeshCore configuration\n\n\
             [bridge]\n\
             state_file = \"~/.local/state/intermesh/state.json\"\n\
             max_chunks = 3\n\
             log_format = \"text\"\n\n\
             [meshtastic]\n\
             {mt_link}\n\
             hop_limit = 3\n\
             want_ack = true\n\
             ignore_via_mqtt = true\n\
             send_gap_ms = 2500\n\
             airtime_cap_ms_per_hour = 180000\n\n\
             [meshcore]\n\
             {mc_link}\n\
             send_gap_ms = 1500\n\
             airtime_cap_ms_per_hour = 180000\n\
             app_name = \"intermesh\"\n\n\
             [[direct_routes]]\n\
             name = \"alice\"\n\
             meshtastic_node = \"!20000002\"\n\
             meshcore_pubkey = \"222222222222\"\n\
             prefix = \"[Alice] \"\n\n\
             [[channel_routes]]\n\
             name = \"ops\"\n\
             meshtastic_channel = 1\n\
             meshcore_channel = 1\n\
             direction = \"both\"\n\
             prefix = \"[Ops] \"\n"
        ),
        InitMode::SoloMt | InitMode::CrossCountry => format!(
            "# intermesh Meshtastic <-> Nostr NIP-17 configuration\n\n\
             [bridge]\n\
             state_file = \"~/.local/state/intermesh/state.json\"\n\
             max_chunks = 3\n\
             log_format = \"json\"\n\n\
             [meshtastic]\n\
             {mt_link}\n\
             hop_limit = 3\n\
             want_ack = true\n\
             ignore_via_mqtt = true\n\
             send_gap_ms = 2500\n\
             airtime_cap_ms_per_hour = 180000\n\n\
             [nostr]\n\
             nsec_file = \"{nsec}\"\n\
             use_nip65 = true\n\
             relays = [\"{relay_url}\"]\n\n\
             [[direct_routes]]\n\
             name = \"friend\"\n\
             meshtastic_node = \"!30000003\"\n\
             nostr_npub = \"npub13sp7q3awvrqpa9p2svm7w8ghudghlnrraekwl7qh8w7j8747vjwskvzy2u\"\n\
             prefix = \"[Friend] \"\n"
        ),
        InitMode::SoloMc => format!(
            "# intermesh MeshCore <-> Nostr NIP-17 configuration\n\n\
             [bridge]\n\
             state_file = \"~/.local/state/intermesh/state.json\"\n\
             max_chunks = 3\n\
             log_format = \"json\"\n\n\
             [meshcore]\n\
             {mc_link}\n\
             send_gap_ms = 1500\n\
             airtime_cap_ms_per_hour = 180000\n\
             app_name = \"intermesh\"\n\n\
             [nostr]\n\
             nsec_file = \"{nsec}\"\n\
             use_nip65 = true\n\
             relays = [\"{relay_url}\"]\n\n\
             [[direct_routes]]\n\
             name = \"friend\"\n\
             meshcore_pubkey = \"333333333333\"\n\
             nostr_npub = \"npub13sp7q3awvrqpa9p2svm7w8ghudghlnrraekwl7qh8w7j8747vjwskvzy2u\"\n\
             prefix = \"[Friend] \"\n"
        ),
    };

    if let Err(e) = write_owner_only_config(&out_path, &content, force) {
        eprintln!("failed to write '{}': {e}", out_path.display());
        return ExitCode::from(1);
    }
    println!("wrote config: {}", out_path.display());
    ExitCode::SUCCESS
}

fn write_owner_only_config(path: &Path, content: &str, force: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir '{}': {e}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| e.to_string())?;
    file.write_all(content.as_bytes())
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())
}
