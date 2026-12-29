#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch, Mutex};
use tokio::time::{timeout, Instant};

use intermesh_core::airtime::meshcore_charged_ms;
use intermesh_core::model::Message;
use intermesh_core::translate::meshcore::{from_meshcore_channel, from_meshcore_contact};
use intermesh_core::wire::meshcore::{
    cmd_app_start, cmd_device_query, cmd_get_contacts, cmd_send_channel_txt_msg, cmd_send_txt_msg,
    cmd_sync_next_message, frame, parse_response, Deframer, Response, TXT_TYPE_PLAIN,
};

use crate::config::{LogFormat, MeshcoreConfig};
use crate::connectors::{log_event, now_ms, now_secs};
use crate::state::StateStore;
use crate::stream;

const SERIAL_BOOT_DELAY: Duration = Duration::from_secs(2);
const REPLY_WAIT: Duration = Duration::from_secs(5);
const SYNC_EVERY: Duration = Duration::from_secs(10);
const CONTACTS_REFRESH_EVERY: Duration = Duration::from_secs(300);
const FULL_BACKOFF: Duration = Duration::from_secs(1);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const ERR_TABLE_FULL: u8 = 0x03;

#[derive(Debug, Clone)]
pub enum MeshcoreOutbound {
    Dm {
        pubkey_prefix: [u8; 6],
        text: String,
    },
    Channel {
        channel: u8,
        text: String,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MeshcoreContactInfo {
    pub name: String,
    pub pubkey_prefix: String,
    pub pubkey: String,
    pub last_advert_timestamp: u32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MeshcoreProbe {
    pub name: String,
    pub pubkey: [u8; 32],
    pub pubkey_hex: String,
    pub prefix_hex: String,
    pub fw_ver: Option<u8>,
    pub version: Option<String>,
    pub model: Option<String>,
    pub max_channels: Option<u8>,
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub tx_power: u8,
    pub max_tx_power: u8,
    pub contacts: Vec<MeshcoreContactInfo>,
}

/// Runs a single handshake against the MeshCore companion to verify connectivity.
pub async fn probe(cfg: &MeshcoreConfig) -> Result<MeshcoreProbe, String> {
    let (mut reader, mut writer) = timeout(
        PROBE_TIMEOUT,
        stream::open(cfg.host.as_deref(), cfg.serial.as_deref()),
    )
    .await
    .map_err(|_| "timed out opening MeshCore stream".to_string())??;

    if writer.is_serial() {
        tokio::time::sleep(SERIAL_BOOT_DELAY).await;
    }

    let mut deframer = Deframer::default();
    let mut queued_frames: VecDeque<Vec<u8>> = VecDeque::new();
    let mut buf = [0u8; 1024];

    // 1. Device query
    let dq = frame(&cmd_device_query(3)).map_err(|e| e.to_string())?;
    if !writer.write(dq).await {
        return Err("failed to send CMD_DEVICE_QUERY to MeshCore".into());
    }
    let dev = read_matching(
        &mut reader,
        &mut deframer,
        &mut queued_frames,
        &mut buf,
        PROBE_TIMEOUT,
        |r| matches!(r, Response::DeviceInfo(_)),
    )
    .await?;
    let (fw_ver, version, model, max_channels) = match dev {
        Response::DeviceInfo(d) => (Some(d.fw_ver), d.version, d.model, d.max_channels),
        _ => (None, None, None, None),
    };

    // 2. App start -> SelfInfo
    let app = frame(&cmd_app_start(&cfg.app_name).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if !writer.write(app).await {
        return Err("failed to send CMD_APP_START to MeshCore".into());
    }
    let self_info = match read_matching(
        &mut reader,
        &mut deframer,
        &mut queued_frames,
        &mut buf,
        PROBE_TIMEOUT,
        |r| matches!(r, Response::SelfInfo(_)),
    )
    .await?
    {
        Response::SelfInfo(info) => info,
        _ => return Err("unexpected MeshCore response to APP_START".into()),
    };

    // 3. Get contacts
    let gc = frame(&cmd_get_contacts(None)).map_err(|e| e.to_string())?;
    if !writer.write(gc).await {
        return Err("failed to send CMD_GET_CONTACTS to MeshCore".into());
    }
    let mut contacts = Vec::new();
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out reading MeshCore contact list".into());
        }
        let resp = read_next(
            &mut reader,
            &mut deframer,
            &mut queued_frames,
            &mut buf,
            left,
        )
        .await?;
        match resp {
            Response::Contact(c) => {
                let pubkey_hex = intermesh_core::model::hex_encode(&c.pubkey);
                let pubkey_prefix = intermesh_core::model::hex_encode(&c.pubkey[..6]);
                contacts.push(MeshcoreContactInfo {
                    name: c.name,
                    pubkey_prefix,
                    pubkey: pubkey_hex,
                    last_advert_timestamp: c.last_advert_timestamp,
                });
            }
            Response::EndOfContacts { .. } => break,
            Response::ContactsStart { .. } => {}
            _ => {}
        }
    }

    let pubkey_hex = intermesh_core::model::hex_encode(&self_info.pubkey);
    let prefix_hex = intermesh_core::model::hex_encode(&self_info.pubkey[..6]);
    Ok(MeshcoreProbe {
        name: self_info.name,
        pubkey: self_info.pubkey,
        pubkey_hex,
        prefix_hex,
        fw_ver,
        version,
        model,
        max_channels,
        freq_khz: self_info.freq_khz,
        bw_hz: self_info.bw_hz,
        sf: self_info.sf,
        cr: self_info.cr,
        tx_power: self_info.tx_power,
        max_tx_power: self_info.max_tx_power,
        contacts,
    })
}

async fn read_next(
    reader: &mut stream::Reader,
    deframer: &mut Deframer,
    queued_frames: &mut VecDeque<Vec<u8>>,
    buf: &mut [u8],
    wait: Duration,
) -> Result<Response, String> {
    let deadline = Instant::now() + wait;
    loop {
        while let Some(raw) = queued_frames.pop_front() {
            if let Ok(resp) = parse_response(&raw) {
                return Ok(resp);
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out waiting for MeshCore frame".into());
        }
        match timeout(left, reader.next(buf)).await {
            Ok(Some(bytes)) => {
                queued_frames.extend(deframer.push(&bytes));
            }
            Ok(None) => return Err("MeshCore stream closed".into()),
            Err(_) => return Err("timed out waiting for MeshCore response".into()),
        }
    }
}

async fn read_matching(
    reader: &mut stream::Reader,
    deframer: &mut Deframer,
    queued_frames: &mut VecDeque<Vec<u8>>,
    buf: &mut [u8],
    wait: Duration,
    pred: impl Fn(&Response) -> bool,
) -> Result<Response, String> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let resp = read_next(reader, deframer, queued_frames, buf, left).await?;
        if pred(&resp) {
            return Ok(resp);
        }
    }
}

enum Pending {
    DeviceQuery,
    AppStart,
    GetContacts,
    Sync,
    SendDm(MeshcoreOutbound),
    SendChannel(MeshcoreOutbound),
}

/// Spawns the background MeshCore companion connector task.
pub fn spawn(
    cfg: MeshcoreConfig,
    inbound_tx: mpsc::Sender<Message>,
    state: Arc<Mutex<StateStore>>,
    log_fmt: LogFormat,
    shutdown_rx: watch::Receiver<bool>,
) -> mpsc::Sender<MeshcoreOutbound> {
    let (out_tx, mut out_rx) = mpsc::channel::<MeshcoreOutbound>(128);

    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        let mut outbox: VecDeque<MeshcoreOutbound> = VecDeque::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            match stream::open(cfg.host.as_deref(), cfg.serial.as_deref()).await {
                Ok((reader, mut writer)) => {
                    log_event(log_fmt, "info", "meshcore_connected", "stream opened");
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
                        "meshcore_disconnected",
                        "reconnecting after stream close",
                    );
                }
                Err(err) => {
                    log_event(log_fmt, "warn", "meshcore_connect_failed", &err);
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
    cfg: &MeshcoreConfig,
    mut reader: stream::Reader,
    writer: &mut stream::Writer,
    inbound_tx: &mpsc::Sender<Message>,
    out_rx: &mut mpsc::Receiver<MeshcoreOutbound>,
    outbox: &mut VecDeque<MeshcoreOutbound>,
    state: &Arc<Mutex<StateStore>>,
    log_fmt: LogFormat,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let mut deframer = Deframer::default();
    let mut buf = [0u8; 1024];
    let mut self_pubkey: Option<[u8; 32]> = None;
    let mut contacts: HashMap<[u8; 6], [u8; 32]> = HashMap::new();
    let mut need_sync = false;
    let mut need_contacts = false;
    let mut next_send = Instant::now();
    let mut next_sync = Instant::now() + SYNC_EVERY;
    let mut next_contacts = Instant::now() + CONTACTS_REFRESH_EVERY;
    let gap = Duration::from_millis(cfg.send_gap_ms);
    let mut shutdown = shutdown_rx.clone();

    let Ok(dq) = frame(&cmd_device_query(3)) else {
        return;
    };
    if !writer.write(dq).await {
        return;
    }
    let mut pending: Option<(Pending, Instant)> =
        Some((Pending::DeviceQuery, Instant::now() + REPLY_WAIT));

    loop {
        if *shutdown.borrow() {
            return;
        }

        if pending.is_none() {
            if self_pubkey.is_none() {
                let Ok(app_cmd) = cmd_app_start(&cfg.app_name) else {
                    return;
                };
                let Ok(framed) = frame(&app_cmd) else {
                    return;
                };
                if !writer.write(framed).await {
                    return;
                }
                pending = Some((Pending::AppStart, Instant::now() + REPLY_WAIT));
            } else if need_contacts {
                need_contacts = false;
                let Ok(gc) = frame(&cmd_get_contacts(None)) else {
                    return;
                };
                if !writer.write(gc).await {
                    return;
                }
                pending = Some((Pending::GetContacts, Instant::now() + REPLY_WAIT));
            } else if need_sync {
                need_sync = false;
                let Ok(sync_cmd) = frame(&cmd_sync_next_message()) else {
                    return;
                };
                if !writer.write(sync_cmd).await {
                    return;
                }
                pending = Some((Pending::Sync, Instant::now() + REPLY_WAIT));
            } else if Instant::now() >= next_send {
                while let Some(item) = outbox.pop_front() {
                    let payload_len = match &item {
                        MeshcoreOutbound::Dm { text, .. } => text.len(),
                        MeshcoreOutbound::Channel { text, .. } => text.len(),
                    };
                    let ms = meshcore_charged_ms(payload_len);
                    let allowed = {
                        let mut guard = state.lock().await;
                        let ok = guard.state_mut().meshcore_airtime.reserve(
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
                            "meshcore_airtime_cap",
                            "hourly EU 868 airtime reservation cap reached; dropping outbound frame",
                        );
                        continue;
                    }

                    let ts = now_secs() as u32;
                    let (cmd_bytes, next_pending) = match &item {
                        MeshcoreOutbound::Dm {
                            pubkey_prefix,
                            text,
                        } => match cmd_send_txt_msg(TXT_TYPE_PLAIN, 0, ts, *pubkey_prefix, text) {
                            Ok(b) => (b, Pending::SendDm(item)),
                            Err(e) => {
                                log_event(log_fmt, "warn", "meshcore_encode_error", &e.to_string());
                                continue;
                            }
                        },
                        MeshcoreOutbound::Channel { channel, text } => {
                            match cmd_send_channel_txt_msg(*channel, ts, text) {
                                Ok(b) => (b, Pending::SendChannel(item)),
                                Err(e) => {
                                    log_event(
                                        log_fmt,
                                        "warn",
                                        "meshcore_encode_error",
                                        &e.to_string(),
                                    );
                                    continue;
                                }
                            }
                        }
                    };
                    let Ok(framed) = frame(&cmd_bytes) else {
                        continue;
                    };
                    if !writer.write(framed).await {
                        let put_back = match next_pending {
                            Pending::SendDm(i) | Pending::SendChannel(i) => i,
                            _ => unreachable!(),
                        };
                        outbox.push_front(put_back);
                        return;
                    }
                    pending = Some((next_pending, Instant::now() + REPLY_WAIT));
                    break;
                }
            }
        }

        let idle = pending.is_none() && self_pubkey.is_some();
        let waiting_send = idle && !outbox.is_empty() && next_send > Instant::now();
        let deadline = pending.as_ref().map_or(next_sync, |(_, d)| *d);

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
            _ = tokio::time::sleep_until(next_send), if waiting_send => {}
            _ = tokio::time::sleep_until(deadline) => {
                match pending.take() {
                    Some((Pending::DeviceQuery | Pending::AppStart, _)) => return,
                    Some((Pending::SendDm(i) | Pending::SendChannel(i), _)) => {
                        outbox.push_front(i);
                    }
                    Some((Pending::GetContacts | Pending::Sync, _)) | None => {}
                }
                if Instant::now() >= next_sync {
                    need_sync = true;
                    next_sync = Instant::now() + SYNC_EVERY;
                }
                if Instant::now() >= next_contacts {
                    need_contacts = true;
                    next_contacts = Instant::now() + CONTACTS_REFRESH_EVERY;
                }
            }
            got = reader.next(&mut buf) => {
                let Some(bytes) = got else { return };
                for raw in deframer.push(&bytes) {
                    let Ok(resp) = parse_response(&raw) else { continue };
                    match resp {
                        Response::MsgWaiting => {
                            need_sync = true;
                            continue;
                        }
                        Response::SendConfirmed { ack_tag, trip_time_ms } => {
                            log_event(
                                log_fmt,
                                "info",
                                "meshcore_send_confirmed",
                                &format!("tag={ack_tag:#010x} trip_ms={trip_time_ms}"),
                            );
                            continue;
                        }
                        Response::NewAdvert(c) => {
                            let mut prefix = [0u8; 6];
                            prefix.copy_from_slice(&c.pubkey[..6]);
                            contacts.insert(prefix, c.pubkey);
                            log_event(
                                log_fmt,
                                "info",
                                "meshcore_new_advert",
                                &format!("name={} prefix={}", c.name, intermesh_core::model::hex_encode(&prefix)),
                            );
                            continue;
                        }
                        Response::Advert(pubkey) => {
                            let mut prefix = [0u8; 6];
                            prefix.copy_from_slice(&pubkey[..6]);
                            contacts.insert(prefix, pubkey);
                            continue;
                        }
                        Response::ContactDeleted(pubkey) => {
                            let mut prefix = [0u8; 6];
                            prefix.copy_from_slice(&pubkey[..6]);
                            contacts.remove(&prefix);
                            log_event(
                                log_fmt,
                                "info",
                                "meshcore_contact_deleted",
                                &format!("prefix={}", intermesh_core::model::hex_encode(&prefix)),
                            );
                            continue;
                        }
                        _ => {}
                    }

                    match pending.take() {
                        Some((Pending::DeviceQuery, d)) => {
                            if let Response::DeviceInfo(info) = resp {
                                log_event(
                                    log_fmt,
                                    "info",
                                    "meshcore_device",
                                    &format!(
                                        "fw_ver={} version={} max_channels={:?}",
                                        info.fw_ver,
                                        info.version.as_deref().unwrap_or("unknown"),
                                        info.max_channels
                                    ),
                                );
                                let Ok(app_cmd) = cmd_app_start(&cfg.app_name) else { return };
                                let Ok(framed) = frame(&app_cmd) else { return };
                                if !writer.write(framed).await { return; }
                                pending = Some((Pending::AppStart, Instant::now() + REPLY_WAIT));
                            } else {
                                pending = Some((Pending::DeviceQuery, d));
                            }
                        }
                        Some((Pending::AppStart, d)) => {
                            if let Response::SelfInfo(info) = resp {
                                self_pubkey = Some(info.pubkey);
                                need_contacts = true;
                                need_sync = true;
                                log_event(
                                    log_fmt,
                                    "info",
                                    "meshcore_ready",
                                    &format!("name={}", info.name),
                                );
                            } else {
                                pending = Some((Pending::AppStart, d));
                            }
                        }
                        Some((Pending::GetContacts, d)) => match resp {
                            Response::ContactsStart { .. } => {
                                pending = Some((Pending::GetContacts, Instant::now() + REPLY_WAIT));
                            }
                            Response::Contact(c) => {
                                let mut prefix = [0u8; 6];
                                prefix.copy_from_slice(&c.pubkey[..6]);
                                contacts.insert(prefix, c.pubkey);
                                pending = Some((Pending::GetContacts, Instant::now() + REPLY_WAIT));
                            }
                            Response::EndOfContacts { .. } | Response::Err(_) => {}
                            _ => pending = Some((Pending::GetContacts, d)),
                        },
                        Some((Pending::Sync, d)) => match resp {
                            Response::ContactMsg(msg) => {
                                if let Some(self_pk) = self_pubkey {
                                    let resolved = contacts.get(&msg.pubkey_prefix).copied();
                                    match from_meshcore_contact(&msg, self_pk, resolved) {
                                        Ok(Some(canon)) => {
                                            let _ = inbound_tx.send(canon).await;
                                        }
                                        Ok(None) => {}
                                        Err(e) => log_event(log_fmt, "warn", "meshcore_decode_warn", &e.to_string()),
                                    }
                                }
                                need_sync = true;
                            }
                            Response::ChannelMsg(msg) => {
                                match from_meshcore_channel(&msg) {
                                    Ok(Some(canon)) => {
                                        let _ = inbound_tx.send(canon).await;
                                    }
                                    Ok(None) => {}
                                    Err(e) => log_event(log_fmt, "warn", "meshcore_decode_warn", &e.to_string()),
                                }
                                need_sync = true;
                            }
                            Response::NoMoreMessages | Response::Err(_) => {}
                            _ => pending = Some((Pending::Sync, d)),
                        },
                        Some((Pending::SendDm(item), d)) => match resp {
                            Response::Sent { is_flood, expected_ack, est_timeout_ms } => {
                                log_event(
                                    log_fmt,
                                    "info",
                                    "meshcore_dm_sent",
                                    &format!("flood={is_flood} ack={expected_ack:#010x} est_ms={est_timeout_ms}"),
                                );
                                next_send = Instant::now() + gap;
                            }
                            Response::Err(Some(ERR_TABLE_FULL)) => {
                                outbox.push_front(item);
                                next_send = Instant::now() + FULL_BACKOFF;
                            }
                            Response::Err(code) => {
                                log_event(
                                    log_fmt,
                                    "warn",
                                    "meshcore_dm_error",
                                    &format!("err_code={code:?}"),
                                );
                                next_send = Instant::now() + gap;
                            }
                            _ => pending = Some((Pending::SendDm(item), d)),
                        },
                        Some((Pending::SendChannel(item), d)) => match resp {
                            Response::Ok(_) => {
                                next_send = Instant::now() + gap;
                            }
                            Response::Err(Some(ERR_TABLE_FULL)) => {
                                outbox.push_front(item);
                                next_send = Instant::now() + FULL_BACKOFF;
                            }
                            Response::Err(code) => {
                                log_event(
                                    log_fmt,
                                    "warn",
                                    "meshcore_channel_error",
                                    &format!("err_code={code:?}"),
                                );
                                next_send = Instant::now() + gap;
                            }
                            _ => pending = Some((Pending::SendChannel(item), d)),
                        },
                        None => {}
                    }
                }
            }
        }
    }
}
