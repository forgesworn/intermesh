#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch, Mutex};
use tokio::time::{timeout, Instant};

use intermesh_core::airtime::meshtastic_charged_ms;
use intermesh_core::model::Message;
use intermesh_core::translate::meshtastic::{from_meshtastic_packet, MeshtasticTranslateOptions};
use intermesh_core::wire::meshtastic::{
    frame, parse_from_radio, to_radio_heartbeat, to_radio_text, to_radio_want_config, Deframer,
    FromRadio, BROADCAST,
};

use crate::config::{LogFormat, MeshtasticConfig};
use crate::connectors::{log_event, now_ms};
use crate::state::StateStore;
use crate::stream;

const SERIAL_BOOT_DELAY: Duration = Duration::from_secs(2);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum MeshtasticOutbound {
    Dm { to: u32, text: String },
    Channel { channel: u32, text: String },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MeshtasticNodeInfo {
    pub num: u32,
    pub node_id: String,
    pub short_name: String,
    pub long_name: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MeshtasticProbe {
    pub my_node_num: u32,
    pub node_id: String,
    pub firmware_version: Option<String>,
    pub nodes: Vec<MeshtasticNodeInfo>,
}

/// Runs a single handshake against the configured Meshtastic radio to verify connectivity.
pub async fn probe(cfg: &MeshtasticConfig) -> Result<MeshtasticProbe, String> {
    let (mut reader, mut writer) = timeout(
        PROBE_TIMEOUT,
        stream::open(cfg.host.as_deref(), cfg.serial.as_deref()),
    )
    .await
    .map_err(|_| "timed out opening Meshtastic stream".to_string())??;

    if writer.is_serial() {
        tokio::time::sleep(SERIAL_BOOT_DELAY).await;
    }

    let want_id = 0x494d_0001;
    let payload = frame(&to_radio_want_config(want_id)).map_err(|e| e.to_string())?;
    if !writer.write(payload).await {
        return Err("failed to write want_config_id to Meshtastic radio".into());
    }

    let mut deframer = Deframer::default();
    let mut buf = [0u8; 1024];
    let mut my_node_num: Option<u32> = None;
    let mut firmware_version: Option<String> = None;
    let mut nodes: Vec<MeshtasticNodeInfo> = Vec::new();
    let deadline = Instant::now() + PROBE_TIMEOUT;

    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        match timeout(left, reader.next(&mut buf)).await {
            Ok(Some(bytes)) => {
                for raw in deframer.push(&bytes) {
                    if let Ok(fr) = parse_from_radio(&raw) {
                        match fr {
                            FromRadio::MyNodeInfo { my_node_num: num } => my_node_num = Some(num),
                            FromRadio::Metadata {
                                firmware_version: fw,
                            } => firmware_version = Some(fw),
                            FromRadio::NodeInfo {
                                num,
                                id,
                                long_name,
                                short_name,
                            } => {
                                let node_id = if id.is_empty() {
                                    format!("!{num:08x}")
                                } else {
                                    id
                                };
                                if let Some(existing) = nodes.iter_mut().find(|n| n.num == num) {
                                    existing.node_id = node_id;
                                    existing.short_name = short_name;
                                    existing.long_name = long_name;
                                } else {
                                    nodes.push(MeshtasticNodeInfo {
                                        num,
                                        node_id,
                                        short_name,
                                        long_name,
                                    });
                                }
                            }
                            FromRadio::ConfigCompleteId(id) if id == want_id => {
                                if let Some(num) = my_node_num {
                                    return Ok(MeshtasticProbe {
                                        my_node_num: num,
                                        node_id: format!("!{num:08x}"),
                                        firmware_version,
                                        nodes,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(None) => return Err("Meshtastic stream closed during handshake".into()),
            Err(_) => break,
        }
    }

    if let Some(num) = my_node_num {
        Ok(MeshtasticProbe {
            my_node_num: num,
            node_id: format!("!{num:08x}"),
            firmware_version,
            nodes,
        })
    } else {
        Err("Meshtastic radio did not report MyNodeInfo within 5s".into())
    }
}

/// Spawns the background Meshtastic serial/TCP connector task.
pub fn spawn(
    cfg: MeshtasticConfig,
    inbound_tx: mpsc::Sender<Message>,
    state: Arc<Mutex<StateStore>>,
    log_fmt: LogFormat,
    shutdown_rx: watch::Receiver<bool>,
) -> mpsc::Sender<MeshtasticOutbound> {
    let (out_tx, mut out_rx) = mpsc::channel::<MeshtasticOutbound>(128);

    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        let mut outbox: VecDeque<MeshtasticOutbound> = VecDeque::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            match stream::open(cfg.host.as_deref(), cfg.serial.as_deref()).await {
                Ok((reader, mut writer)) => {
                    log_event(log_fmt, "info", "meshtastic_connected", "stream opened");
                    backoff = Duration::from_secs(1);
                    if writer.is_serial() {
                        tokio::time::sleep(SERIAL_BOOT_DELAY).await;
                    }
                    run_session(
                        &cfg,
                        reader,
                        &mut writer,
                        &inbound_tx,
                        &mut out_rx,
                        &mut outbox,
                        &state,
                        log_fmt,
                        &shutdown_rx,
                    )
                    .await;
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    log_event(
                        log_fmt,
                        "warn",
                        "meshtastic_disconnected",
                        "reconnecting after stream close",
                    );
                }
                Err(err) => {
                    log_event(log_fmt, "warn", "meshtastic_connect_failed", &err);
                }
            }

            let mut wait_shutdown = shutdown_rx.clone();
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = wait_shutdown.changed() => {
                    if *wait_shutdown.borrow() {
                        break;
                    }
                }
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    });

    out_tx
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    cfg: &MeshtasticConfig,
    mut reader: stream::Reader,
    writer: &mut stream::Writer,
    inbound_tx: &mpsc::Sender<Message>,
    out_rx: &mut mpsc::Receiver<MeshtasticOutbound>,
    outbox: &mut VecDeque<MeshtasticOutbound>,
    state: &Arc<Mutex<StateStore>>,
    log_fmt: LogFormat,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let want_id = getrandom::u32().unwrap_or(1) | 1;
    let Ok(cfg_frame) = frame(&to_radio_want_config(want_id)) else {
        return;
    };
    if !writer.write(cfg_frame).await {
        return;
    }

    let mut deframer = Deframer::default();
    let mut buf = [0u8; 1024];
    let mut my_node_num: Option<u32> = None;
    let mut queue_free: Option<u32> = None;
    let mut next_send = Instant::now();
    let mut next_heartbeat = Instant::now() + HEARTBEAT_INTERVAL;
    let gap = Duration::from_millis(cfg.send_gap_ms);
    let translate_opts = MeshtasticTranslateOptions {
        ignore_via_mqtt: cfg.ignore_via_mqtt,
        forward_position: cfg.forward_position,
        position_precision_decimals: cfg.position_precision_decimals,
        forward_telemetry: cfg.forward_telemetry,
    };
    let mut shutdown = shutdown_rx.clone();

    loop {
        if *shutdown.borrow() {
            return;
        }

        // Send queued outbound messages when handshake complete, queue has room, and gap elapsed.
        while my_node_num.is_some() && Instant::now() >= next_send && queue_free.unwrap_or(1) > 0 {
            let Some(item) = outbox.pop_front() else {
                break;
            };
            let (to, channel, text) = match &item {
                MeshtasticOutbound::Dm { to, text } => (*to, 0, text.as_str()),
                MeshtasticOutbound::Channel { channel, text } => {
                    (BROADCAST, *channel, text.as_str())
                }
            };

            let ms = meshtastic_charged_ms(text.len());
            let allowed = {
                let mut guard = state.lock().await;
                let ok = guard.state_mut().meshtastic_airtime.reserve(
                    now_ms(),
                    ms,
                    cfg.airtime_cap_ms_per_hour,
                );
                if ok {
                    let _ = guard.save();
                }
                ok
            };

            if !allowed {
                log_event(
                    log_fmt,
                    "warn",
                    "meshtastic_airtime_cap",
                    "hourly EU 868 airtime reservation cap reached; dropping outbound packet",
                );
                continue;
            }

            let pkt_id = getrandom::u32().unwrap_or(1) | 1;
            let raw_packet =
                match to_radio_text(to, channel, text, pkt_id, cfg.hop_limit, cfg.want_ack) {
                    Ok(p) => p,
                    Err(e) => {
                        log_event(log_fmt, "warn", "meshtastic_encode_error", &e.to_string());
                        continue;
                    }
                };
            let Ok(framed) = frame(&raw_packet) else {
                continue;
            };
            if !writer.write(framed).await {
                outbox.push_front(item);
                return;
            }
            match &item {
                MeshtasticOutbound::Dm { to, .. } => log_event(
                    log_fmt,
                    "info",
                    "meshtastic_dm_sent",
                    &format!("to=!{to:08x} id={pkt_id:#010x}"),
                ),
                MeshtasticOutbound::Channel { channel, .. } => log_event(
                    log_fmt,
                    "info",
                    "meshtastic_channel_sent",
                    &format!("ch={channel} id={pkt_id:#010x}"),
                ),
            }
            if let Some(free) = queue_free.as_mut() {
                *free = free.saturating_sub(1);
            }
            next_send = Instant::now() + gap;
        }

        let can_send_later = my_node_num.is_some()
            && !outbox.is_empty()
            && queue_free.unwrap_or(1) > 0
            && next_send > Instant::now();

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            maybe_out = out_rx.recv() => {
                match maybe_out {
                    Some(msg) => {
                        if outbox.len() >= 128 {
                            outbox.pop_front();
                        }
                        outbox.push_back(msg);
                    }
                    None => return,
                }
            }
            _ = tokio::time::sleep_until(next_send), if can_send_later => {}
            _ = tokio::time::sleep_until(next_heartbeat) => {
                next_heartbeat = Instant::now() + HEARTBEAT_INTERVAL;
                if let Ok(hb) = frame(&to_radio_heartbeat()) {
                    if !writer.write(hb).await {
                        return;
                    }
                }
            }
            got = reader.next(&mut buf) => {
                let Some(bytes) = got else { return };
                for raw in deframer.push(&bytes) {
                    let Ok(fr) = parse_from_radio(&raw) else { continue };
                    match fr {
                        FromRadio::MyNodeInfo { my_node_num: num } => {
                            my_node_num = Some(num);
                            log_event(
                                log_fmt,
                                "info",
                                "meshtastic_ready",
                                &format!("node !{num:08x}"),
                            );
                        }
                        FromRadio::Metadata { firmware_version } => {
                            log_event(
                                log_fmt,
                                "info",
                                "meshtastic_firmware",
                                &firmware_version,
                            );
                        }
                        FromRadio::QueueStatus { free, .. } => {
                            queue_free = Some(free);
                        }
                        FromRadio::Packet(pkt) => {
                            if let Some(self_num) = my_node_num {
                                match from_meshtastic_packet(&pkt, self_num, &translate_opts) {
                                    Ok(Some(msg)) => {
                                        let _ = inbound_tx.send(msg).await;
                                    }
                                    Ok(None) => {}
                                    Err(err) => log_event(
                                        log_fmt,
                                        "warn",
                                        "meshtastic_decode_warn",
                                        &err.to_string(),
                                    ),
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}
