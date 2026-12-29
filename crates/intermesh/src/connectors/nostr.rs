#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Once};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use intermesh_core::model::{hex_encode, Message};
use intermesh_core::translate::nostr::from_nostr_dm;
use intermesh_nostr::event::{
    build_nip42_auth_event, parse_nip65_relays, NostrEvent, KIND_GIFT_WRAP, KIND_NIP65_RELAYS,
};
use intermesh_nostr::nip17::{gift_wrap, unwrap_gift_wrap};

use crate::config::{load_nostr_identity, LoadedNostrIdentity, LogFormat, NostrConfig};
use crate::connectors::{log_event, now_secs};
use crate::state::StateStore;

static RUSTLS_INIT: Once = Once::new();
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;

fn ws_config() -> WebSocketConfig {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(MAX_WS_FRAME_BYTES);
    cfg.max_frame_size = Some(MAX_WS_FRAME_BYTES);
    cfg
}

pub fn ensure_rustls_ring_provider() {
    RUSTLS_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Debug, Clone)]
pub struct NostrOutbound {
    pub recipient: [u8; 32],
    pub content: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NostrProbe {
    pub npub: String,
    pub relays_ok: Vec<String>,
    pub nip42_authed_relays: Vec<String>,
}

/// Validates key material, persona derivation, and WebSocket connectivity to every configured relay.
pub async fn probe(cfg: &NostrConfig) -> Result<NostrProbe, String> {
    ensure_rustls_ring_provider();
    let ident = load_nostr_identity(cfg, now_secs())?;
    let mut relays_ok = Vec::with_capacity(cfg.relays.len());
    let mut nip42_authed_relays = Vec::new();
    for url in &cfg.relays {
        let (mut ws, _) = timeout(
            PROBE_TIMEOUT,
            tokio_tungstenite::connect_async_with_config(url.as_str(), Some(ws_config()), false),
        )
        .await
        .map_err(|_| format!("timed out connecting to relay '{url}'"))?
        .map_err(|e| format!("failed to connect to relay '{url}': {e}"))?;

        if cfg.allow_nip42_auth {
            let auth_deadline = tokio::time::Instant::now() + Duration::from_millis(400);
            let mut sent_auth_id: Option<String> = None;
            loop {
                let left = auth_deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                match timeout(left, ws.next()).await {
                    Ok(Some(Ok(WsMessage::Text(text)))) => {
                        let Ok(arr) = serde_json::from_str::<Value>(text.as_str()) else {
                            continue;
                        };
                        match arr[0].as_str() {
                            Some("AUTH") => {
                                if let Some(challenge) = arr[1].as_str() {
                                    let auth_ev = build_nip42_auth_event(
                                        &ident.secret_key,
                                        url,
                                        challenge,
                                        now_secs(),
                                    )
                                    .map_err(|e| e.to_string())?;
                                    sent_auth_id = Some(auth_ev.id.clone());
                                    let msg = json!(["AUTH", auth_ev]);
                                    ws.send(WsMessage::text(msg.to_string())).await.map_err(
                                        |e| format!("relay AUTH send failed on '{url}': {e}"),
                                    )?;
                                }
                            }
                            Some("OK") => {
                                if let Some(ref auth_id) = sent_auth_id {
                                    if arr[1].as_str() == Some(auth_id.as_str()) {
                                        if arr[2].as_bool().unwrap_or(false) {
                                            nip42_authed_relays.push(url.clone());
                                            break;
                                        }
                                        let reason = arr[3].as_str().unwrap_or("auth rejected");
                                        return Err(format!(
                                            "relay '{url}' rejected NIP-42 AUTH: {reason}"
                                        ));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => break,
                }
            }
        }

        let _ = ws.close(None).await;
        relays_ok.push(url.clone());
    }
    Ok(NostrProbe {
        npub: ident.npub,
        relays_ok,
        nip42_authed_relays,
    })
}

struct RelayPublishReq {
    event: NostrEvent,
    ack_tx: oneshot::Sender<Result<(), String>>,
}

/// Spawns Nostr relay sessions, NIP-17 subscription + unwrap loop, and NIP-65-aware publisher.
pub fn spawn(
    cfg: NostrConfig,
    identity: LoadedNostrIdentity,
    route_nostr_pubkeys: Vec<[u8; 32]>,
    inbound_tx: mpsc::Sender<Message>,
    state: Arc<Mutex<StateStore>>,
    log_fmt: LogFormat,
    shutdown_rx: watch::Receiver<bool>,
) -> mpsc::Sender<NostrOutbound> {
    ensure_rustls_ring_provider();

    let (out_tx, mut out_rx) = mpsc::channel::<NostrOutbound>(128);
    let identity = Arc::new(identity);
    let nip65_cache: Arc<Mutex<HashMap<String, Vec<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let relay_senders: Arc<Mutex<HashMap<String, mpsc::Sender<RelayPublishReq>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Spawn one worker per configured relay.
    let route_authors: Vec<String> = route_nostr_pubkeys.iter().map(|k| hex_encode(k)).collect();
    for url in cfg.relays.clone() {
        spawn_relay_worker(
            url,
            cfg.clone(),
            identity.clone(),
            route_authors.clone(),
            inbound_tx.clone(),
            state.clone(),
            nip65_cache.clone(),
            relay_senders.clone(),
            log_fmt,
            shutdown_rx.clone(),
        );
    }

    // Publish optional NIP-78 linkage proof once on startup.
    if let Some(proof_ev) = identity.linkage_proof_event.clone() {
        let configured = cfg.relays.clone();
        let senders = relay_senders.clone();
        let retries = cfg.publish_retries;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = publish_to_relays(&proof_ev, &configured, &senders, retries).await;
        });
    }

    // Outbound DM publisher loop.
    let configured_relays = cfg.relays.clone();
    let allow_insecure_ws = cfg.allow_insecure_ws;
    let use_nip65 = cfg.use_nip65;
    let publish_retries = cfg.publish_retries;
    tokio::spawn(async move {
        let mut shutdown = shutdown_rx;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_out = out_rx.recv() => {
                    let Some(msg) = maybe_out else { break };
                    let now = now_secs();
                    let ev = match gift_wrap(&identity.secret_key, &msg.recipient, &msg.content, now) {
                        Ok(ev) => ev,
                        Err(e) => {
                            log_event(log_fmt, "error", "nostr_wrap_failed", &e.to_string());
                            continue;
                        }
                    };

                    let mut targets = configured_relays.clone();
                    if use_nip65 {
                        let recip_hex = hex_encode(&msg.recipient);
                        let cached = nip65_cache.lock().await.get(&recip_hex).cloned();
                        if let Some(extra) = cached {
                            for url in extra {
                                if !targets.contains(&url) {
                                    // Dynamically spawn transient or cached worker for discovered NIP-65 read relay.
                                    if !relay_senders.lock().await.contains_key(&url) {
                                        let mut tmp_cfg = cfg.clone();
                                        tmp_cfg.allow_insecure_ws = allow_insecure_ws;
                                        spawn_relay_worker(
                                            url.clone(),
                                            tmp_cfg,
                                            identity.clone(),
                                            Vec::new(),
                                            inbound_tx.clone(),
                                            state.clone(),
                                            nip65_cache.clone(),
                                            relay_senders.clone(),
                                            log_fmt,
                                            shutdown.clone(),
                                        );
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                    }
                                    targets.push(url);
                                }
                            }
                        }
                    }

                    match publish_to_relays(&ev, &targets, &relay_senders, publish_retries).await {
                        Ok(ok_count) => log_event(
                            log_fmt,
                            "info",
                            "nostr_dm_published",
                            &format!("acks={ok_count}/{}", targets.len()),
                        ),
                        Err(e) => log_event(log_fmt, "warn", "nostr_publish_failed", &e),
                    }
                }
            }
        }
    });

    out_tx
}

async fn publish_to_relays(
    ev: &NostrEvent,
    targets: &[String],
    relay_senders: &Arc<Mutex<HashMap<String, mpsc::Sender<RelayPublishReq>>>>,
    max_retries: usize,
) -> Result<usize, String> {
    let mut attempt = 0;
    let mut backoff = Duration::from_millis(250);
    loop {
        attempt += 1;
        let senders: Vec<(String, mpsc::Sender<RelayPublishReq>)> = {
            let guard = relay_senders.lock().await;
            targets
                .iter()
                .filter_map(|url| guard.get(url).map(|tx| (url.clone(), tx.clone())))
                .collect()
        };

        let mut ok_count = 0usize;
        let mut rxs = Vec::with_capacity(senders.len());
        for (_, tx) in &senders {
            let (ack_tx, ack_rx) = oneshot::channel();
            if tx
                .send(RelayPublishReq {
                    event: ev.clone(),
                    ack_tx,
                })
                .await
                .is_ok()
            {
                rxs.push(ack_rx);
            }
        }

        for rx in rxs {
            if matches!(timeout(Duration::from_secs(5), rx).await, Ok(Ok(Ok(())))) {
                ok_count += 1;
            }
        }

        if ok_count > 0 {
            return Ok(ok_count);
        }
        if attempt >= max_retries {
            return Err("no relay accepted NIP-17 gift wrap after retries".into());
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_relay_worker(
    url: String,
    cfg: NostrConfig,
    identity: Arc<LoadedNostrIdentity>,
    route_authors: Vec<String>,
    inbound_tx: mpsc::Sender<Message>,
    state: Arc<Mutex<StateStore>>,
    nip65_cache: Arc<Mutex<HashMap<String, Vec<String>>>>,
    relay_senders: Arc<Mutex<HashMap<String, mpsc::Sender<RelayPublishReq>>>>,
    log_fmt: LogFormat,
    shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let (pub_tx, mut pub_rx) = mpsc::channel::<RelayPublishReq>(64);
        relay_senders.lock().await.insert(url.clone(), pub_tx);

        let mut backoff = Duration::from_secs(1);
        let mut seen_events: HashSet<String> = HashSet::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            match tokio_tungstenite::connect_async_with_config(
                url.as_str(),
                Some(ws_config()),
                false,
            )
            .await
            {
                Ok((ws_stream, _)) => {
                    log_event(log_fmt, "info", "nostr_relay_connected", &url);
                    backoff = Duration::from_secs(1);
                    let (mut write, mut read) = ws_stream.split();

                    let since = {
                        let guard = state.lock().await;
                        let last = guard.state().last_nostr_since.unwrap_or_else(now_secs);
                        // NIP-59 randomized wrap timestamps can be up to 48h in the past; use lookback floor on fresh start.
                        let lookback = cfg.since_lookback_secs.max(172_800);
                        last.saturating_sub(lookback)
                    };
                    let self_hex = hex_encode(&identity.public_key);
                    let dm_req = json!([
                        "REQ",
                        "intermesh-dm",
                        {
                            "kinds": [KIND_GIFT_WRAP],
                            "#p": [self_hex],
                            "since": since
                        }
                    ]);
                    if write
                        .send(WsMessage::text(dm_req.to_string()))
                        .await
                        .is_err()
                    {
                        continue;
                    }

                    if cfg.use_nip65 && !route_authors.is_empty() {
                        let nip65_req = json!([
                            "REQ",
                            "intermesh-nip65",
                            {
                                "kinds": [KIND_NIP65_RELAYS],
                                "authors": route_authors
                            }
                        ]);
                        let _ = write.send(WsMessage::text(nip65_req.to_string())).await;
                    }

                    let mut pending_acks: HashMap<String, oneshot::Sender<Result<(), String>>> =
                        HashMap::new();
                    let mut pending_auth_id: Option<String> = None;
                    let mut shutdown = shutdown_rx.clone();
                    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
                    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    keepalive.tick().await;
                    let mut last_rx = tokio::time::Instant::now();

                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => {
                                if *shutdown.borrow() {
                                    let _ = write.close().await;
                                    return;
                                }
                            }
                            _ = keepalive.tick() => {
                                if last_rx.elapsed() >= IDLE_READ_TIMEOUT {
                                    log_event(
                                        log_fmt,
                                        "warn",
                                        "nostr_relay_idle_timeout",
                                        &url,
                                    );
                                    let _ = write.close().await;
                                    break;
                                }
                                if write.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                                    break;
                                }
                            }
                            maybe_pub = pub_rx.recv() => {
                                let Some(req) = maybe_pub else { return };
                                let id = req.event.id.clone();
                                let msg = json!(["EVENT", req.event]);
                                if write.send(WsMessage::text(msg.to_string())).await.is_err() {
                                    let _ = req.ack_tx.send(Err("relay write failed".into()));
                                    break;
                                }
                                pending_acks.insert(id, req.ack_tx);
                            }
                            ws_item = read.next() => {
                                let Some(Ok(frame)) = ws_item else { break };
                                last_rx = tokio::time::Instant::now();
                                let text = match frame {
                                    WsMessage::Text(t) => t,
                                    WsMessage::Ping(payload) => {
                                        if write.send(WsMessage::Pong(payload)).await.is_err() {
                                            break;
                                        }
                                        continue;
                                    }
                                    WsMessage::Pong(_) => continue,
                                    WsMessage::Close(_) => break,
                                    _ => continue,
                                };
                                let Ok(arr) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                                match arr[0].as_str() {
                                    Some("AUTH") => {
                                        if let Some(challenge) = arr[1].as_str() {
                                            if !cfg.allow_nip42_auth {
                                                log_event(
                                                    log_fmt,
                                                    "warn",
                                                    "nostr_nip42_auth_ignored",
                                                    &format!("{url} (set allow_nip42_auth = true to authenticate)"),
                                                );
                                                continue;
                                            }
                                            match build_nip42_auth_event(
                                                &identity.secret_key,
                                                &url,
                                                challenge,
                                                now_secs(),
                                            ) {
                                                Ok(auth_ev) => {
                                                    pending_auth_id = Some(auth_ev.id.clone());
                                                    let msg = json!(["AUTH", auth_ev]);
                                                    if write.send(WsMessage::text(msg.to_string())).await.is_err() {
                                                        break;
                                                    }
                                                    log_event(
                                                        log_fmt,
                                                        "info",
                                                        "nostr_nip42_auth_sent",
                                                        &url,
                                                    );
                                                }
                                                Err(err) => log_event(
                                                    log_fmt,
                                                    "warn",
                                                    "nostr_nip42_auth_error",
                                                    &err.to_string(),
                                                ),
                                            }
                                        }
                                    }
                                    Some("OK") => {
                                        if let Some(ev_id) = arr[1].as_str() {
                                            let accepted = arr[2].as_bool().unwrap_or(false);
                                            if pending_auth_id.as_deref() == Some(ev_id) {
                                                pending_auth_id = None;
                                                if accepted {
                                                    log_event(
                                                        log_fmt,
                                                        "info",
                                                        "nostr_nip42_authenticated",
                                                        &url,
                                                    );
                                                    let _ = write.send(WsMessage::text(dm_req.to_string())).await;
                                                    if cfg.use_nip65 && !route_authors.is_empty() {
                                                        let nip65_req = json!([
                                                            "REQ",
                                                            "intermesh-nip65",
                                                            {
                                                                "kinds": [KIND_NIP65_RELAYS],
                                                                "authors": route_authors
                                                            }
                                                        ]);
                                                        let _ = write.send(WsMessage::text(nip65_req.to_string())).await;
                                                    }
                                                } else {
                                                    let reason = arr[3].as_str().unwrap_or("rejected");
                                                    log_event(
                                                        log_fmt,
                                                        "warn",
                                                        "nostr_nip42_auth_rejected",
                                                        &format!("{url}: {reason}"),
                                                    );
                                                }
                                            } else if let Some(ack_tx) = pending_acks.remove(ev_id) {
                                                if accepted {
                                                    let _ = ack_tx.send(Ok(()));
                                                } else {
                                                    let reason = arr[3].as_str().unwrap_or("rejected");
                                                    let _ = ack_tx.send(Err(reason.to_string()));
                                                }
                                            }
                                        }
                                    }
                                    Some("EVENT") => {
                                        let Ok(ev) = serde_json::from_value::<NostrEvent>(arr[2].clone()) else {
                                            continue;
                                        };
                                        if ev.kind == KIND_NIP65_RELAYS {
                                            let (read_relays, _) = parse_nip65_relays(&ev, cfg.allow_insecure_ws);
                                            if !read_relays.is_empty() {
                                                nip65_cache.lock().await.insert(ev.pubkey.clone(), read_relays);
                                            }
                                            continue;
                                        }
                                        if ev.kind != KIND_GIFT_WRAP {
                                            continue;
                                        }
                                        if !seen_events.insert(ev.id.clone()) {
                                            continue;
                                        }
                                        if seen_events.len() > 4096 {
                                            seen_events.clear();
                                            seen_events.insert(ev.id.clone());
                                        }
                                        match unwrap_gift_wrap(&identity.secret_key, &ev) {
                                            Ok(dm) => {
                                                if let Ok(Some(canon)) = from_nostr_dm(&dm, identity.public_key) {
                                                    {
                                                        let mut guard = state.lock().await;
                                                        let cur = now_secs();
                                                        let prev = guard.state().last_nostr_since.unwrap_or(0);
                                                        guard.state_mut().last_nostr_since = Some(prev.max(cur));
                                                        let _ = guard.save();
                                                    }
                                                    let _ = inbound_tx.send(canon).await;
                                                }
                                            }
                                            Err(err) => {
                                                log_event(
                                                    log_fmt,
                                                    "warn",
                                                    "nostr_unwrap_rejected",
                                                    &err.to_string(),
                                                );
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }

                    for (_, ack_tx) in pending_acks {
                        let _ = ack_tx.send(Err("relay disconnected".into()));
                    }
                }
                Err(err) => {
                    log_event(
                        log_fmt,
                        "warn",
                        "nostr_relay_connect_failed",
                        &format!("{url}: {err}"),
                    );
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
}
