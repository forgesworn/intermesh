use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use intermesh::config::Config;
use intermesh::daemon;
use intermesh_core::model::hex_encode;
use intermesh_core::wire::meshcore::{
    Deframer as McDeframer, CMD_APP_START, CMD_DEVICE_QUERY, CMD_GET_CONTACTS,
    CMD_SEND_CHANNEL_TXT_MSG, CMD_SEND_TXT_MSG, CMD_SYNC_NEXT_MESSAGE, PUSH_MSG_WAITING,
    PUSH_SEND_CONFIRMED, RESP_CHANNEL_MSG_V3, RESP_CONTACT, RESP_CONTACTS_START,
    RESP_CONTACT_MSG_V3, RESP_DEVICE_INFO, RESP_END_OF_CONTACTS, RESP_NO_MORE_MESSAGES, RESP_OK,
    RESP_SELF_INFO, RESP_SENT, TXT_TYPE_PLAIN,
};
use intermesh_core::wire::meshtastic::{
    self, pb, Deframer as MtDeframer, BROADCAST, PORT_POSITION_APP, PORT_TELEMETRY_APP,
    PORT_TEXT_MESSAGE_APP,
};
use intermesh_core::wire::nostr::encode_npub;
use intermesh_nostr::event::{verify_event, NostrEvent, KIND_AUTH, KIND_GIFT_WRAP};
use intermesh_nostr::identity::{encode_nsec, generate_secret, pubkey_from_secret, NsecTreeRoot};
use intermesh_nostr::nip17::{gift_wrap, unwrap_gift_wrap};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("intermesh-{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_owner_only(path: &Path, content: &str) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("open owner-only file");
        f.write_all(content.as_bytes()).expect("write file");
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).expect("write file");
    }
}

async fn wait_until(timeout_dur: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout_dur;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(pred(), "condition not satisfied within {timeout_dur:?}");
}

async fn wait_until_async<F, Fut>(timeout_dur: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout_dur;
    while Instant::now() < deadline {
        if pred().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        pred().await,
        "async condition not satisfied within {timeout_dur:?}"
    );
}

// ------------------------------------------------------------------ Fake Meshtastic TCP radio

struct FakeMeshtastic {
    addr: String,
    received: Arc<Mutex<Vec<(u32, u32, String)>>>,
    inject_tx: mpsc::UnboundedSender<(u32, u32, u32, u32, u32, Vec<u8>)>,
    drop_tx: broadcast::Sender<()>,
    conns: Arc<AtomicUsize>,
}

impl FakeMeshtastic {
    async fn start(my_node_num: u32) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mt");
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_cl = received.clone();
        let (inject_tx, mut inject_rx) =
            mpsc::unbounded_channel::<(u32, u32, u32, u32, u32, Vec<u8>)>();
        let (drop_tx, _) = broadcast::channel::<()>(8);
        let drop_tx_cl = drop_tx.clone();
        let (fan_tx, _) = broadcast::channel::<Vec<u8>>(64);
        let fan_tx_cl = fan_tx.clone();
        let conns = Arc::new(AtomicUsize::new(0));
        let conns_cl = conns.clone();

        // Build injected FromRadio frames and broadcast to active socket.
        tokio::spawn(async move {
            while let Some((from, to, channel, pkt_id, portnum, payload)) = inject_rx.recv().await {
                let mut data = Vec::new();
                pb::uint(&mut data, 1, u64::from(portnum));
                pb::bytes(&mut data, 2, &payload);
                let mut pkt = Vec::new();
                pb::fixed32(&mut pkt, 1, from);
                pb::fixed32(&mut pkt, 2, to);
                if channel != 0 {
                    pb::uint(&mut pkt, 3, u64::from(channel));
                }
                pb::bytes(&mut pkt, 4, &data);
                pb::fixed32(&mut pkt, 6, pkt_id);
                pb::uint(&mut pkt, 7, now_secs());
                let mut fr = Vec::new();
                pb::bytes(&mut fr, 2, &pkt);
                let framed = meshtastic::frame(&fr).unwrap();
                let _ = fan_tx_cl.send(framed);
            }
        });

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                conns_cl.fetch_add(1, Ordering::SeqCst);
                let (mut r, mut w) = stream.into_split();
                let received = received_cl.clone();
                let mut fan_rx = fan_tx.subscribe();
                let mut drop_rx = drop_tx_cl.subscribe();

                tokio::spawn(async move {
                    let mut deframer = MtDeframer::default();
                    let mut buf = [0u8; 1024];
                    loop {
                        tokio::select! {
                            _ = drop_rx.recv() => break,
                            Ok(bytes) = fan_rx.recv() => {
                                if w.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                            got = r.read(&mut buf) => {
                                let Ok(n) = got else { break };
                                if n == 0 { break; }
                                for raw in deframer.push(&buf[..n]) {
                                    let Ok(fields) = pb::fields(&raw) else { continue };
                                    for (f, v) in fields {
                                        match (f, v) {
                                            (3, pb::Value::Int(cfg_id)) => {
                                                // MyNodeInfo + Metadata + QueueStatus + ConfigCompleteId
                                                let mut my = Vec::new();
                                                pb::uint(&mut my, 1, u64::from(my_node_num));
                                                let mut fr1 = Vec::new();
                                                pb::bytes(&mut fr1, 3, &my);
                                                let _ = w.write_all(&meshtastic::frame(&fr1).unwrap()).await;

                                                let mut md = Vec::new();
                                                pb::bytes(&mut md, 1, b"2.7.26.e2e");
                                                let mut fr2 = Vec::new();
                                                pb::bytes(&mut fr2, 13, &md);
                                                let _ = w.write_all(&meshtastic::frame(&fr2).unwrap()).await;

                                                let mut qs = Vec::new();
                                                pb::uint(&mut qs, 2, 16);
                                                pb::uint(&mut qs, 3, 16);
                                                let mut fr3 = Vec::new();
                                                pb::bytes(&mut fr3, 11, &qs);
                                                let _ = w.write_all(&meshtastic::frame(&fr3).unwrap()).await;

                                                let mut user = Vec::new();
                                                pb::bytes(&mut user, 1, format!("!{my_node_num:08x}").as_bytes());
                                                pb::bytes(&mut user, 2, b"Fake Radio");
                                                pb::bytes(&mut user, 3, b"FAKE");
                                                let mut ni = Vec::new();
                                                pb::uint(&mut ni, 1, u64::from(my_node_num));
                                                pb::bytes(&mut ni, 2, &user);
                                                let mut fr_ni = Vec::new();
                                                pb::bytes(&mut fr_ni, 4, &ni);
                                                let _ = w.write_all(&meshtastic::frame(&fr_ni).unwrap()).await;

                                                let mut fr4 = Vec::new();
                                                pb::uint(&mut fr4, 7, cfg_id);
                                                let _ = w.write_all(&meshtastic::frame(&fr4).unwrap()).await;
                                            }
                                            (1, pb::Value::Bytes(pkt_bytes)) => {
                                                let mut to = 0u32;
                                                let mut channel = 0u32;
                                                let mut payload = Vec::new();
                                                if let Ok(pfields) = pb::fields(pkt_bytes) {
                                                    for (pf, pv) in pfields {
                                                        match (pf, pv) {
                                                            (2, pb::Value::Int(n)) => to = n as u32,
                                                            (3, pb::Value::Int(n)) => channel = n as u32,
                                                            (4, pb::Value::Bytes(d)) => {
                                                                if let Ok(dfields) = pb::fields(d) {
                                                                    for (df, dv) in dfields {
                                                                        if let (2, pb::Value::Bytes(p)) = (df, dv) {
                                                                            payload = p.to_vec();
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            _ => {}
                                                        }
                                                    }
                                                }
                                                let text = String::from_utf8_lossy(&payload).to_string();
                                                received.lock().await.push((to, channel, text));

                                                let mut qs = Vec::new();
                                                pb::uint(&mut qs, 2, 16);
                                                pb::uint(&mut qs, 3, 16);
                                                let mut fr_qs = Vec::new();
                                                pb::bytes(&mut fr_qs, 11, &qs);
                                                let _ = w.write_all(&meshtastic::frame(&fr_qs).unwrap()).await;
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });

        Self {
            addr,
            received,
            inject_tx,
            drop_tx,
            conns,
        }
    }

    fn inject_dm(&self, from: u32, to: u32, pkt_id: u32, text: &str) {
        let _ = self.inject_tx.send((
            from,
            to,
            0,
            pkt_id,
            PORT_TEXT_MESSAGE_APP,
            text.as_bytes().to_vec(),
        ));
    }

    fn inject_channel(&self, from: u32, channel: u32, pkt_id: u32, text: &str) {
        let _ = self.inject_tx.send((
            from,
            BROADCAST,
            channel,
            pkt_id,
            PORT_TEXT_MESSAGE_APP,
            text.as_bytes().to_vec(),
        ));
    }

    fn inject_port(
        &self,
        from: u32,
        to: u32,
        channel: u32,
        pkt_id: u32,
        portnum: u32,
        payload: Vec<u8>,
    ) {
        let _ = self
            .inject_tx
            .send((from, to, channel, pkt_id, portnum, payload));
    }
}

// ------------------------------------------------------------------ Fake MeshCore TCP companion

type ReceivedMcDms = Arc<Mutex<Vec<([u8; 6], String)>>>;

struct FakeMeshCore {
    addr: String,
    received_dms: ReceivedMcDms,
    received_channels: Arc<Mutex<Vec<(u8, String)>>>,
    pending_msgs: Arc<Mutex<VecDeque<Vec<u8>>>>,
    wake_tx: broadcast::Sender<()>,
    drop_tx: broadcast::Sender<()>,
    conns: Arc<AtomicUsize>,
}

impl FakeMeshCore {
    async fn start(self_pubkey: [u8; 32], contacts: Vec<([u8; 32], String)>) -> Self {
        Self::start_with_max_channels(self_pubkey, contacts, 40).await
    }

    async fn start_with_max_channels(
        self_pubkey: [u8; 32],
        contacts: Vec<([u8; 32], String)>,
        max_channels: u8,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mc");
        let addr = listener.local_addr().unwrap().to_string();
        let received_dms = Arc::new(Mutex::new(Vec::new()));
        let received_channels = Arc::new(Mutex::new(Vec::new()));
        let pending_msgs = Arc::new(Mutex::new(VecDeque::new()));
        let (wake_tx, _) = broadcast::channel::<()>(32);
        let (drop_tx, _) = broadcast::channel::<()>(8);
        let conns = Arc::new(AtomicUsize::new(0));

        let dms_cl = received_dms.clone();
        let chs_cl = received_channels.clone();
        let pending_cl = pending_msgs.clone();
        let wake_cl = wake_tx.clone();
        let drop_cl = drop_tx.clone();
        let conns_cl = conns.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                conns_cl.fetch_add(1, Ordering::SeqCst);
                let (mut r, mut w) = stream.into_split();
                let dms = dms_cl.clone();
                let chs = chs_cl.clone();
                let pending = pending_cl.clone();
                let contacts = contacts.clone();
                let mut wake_rx = wake_cl.subscribe();
                let mut drop_rx = drop_cl.subscribe();

                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let mut acc: Vec<u8> = Vec::new();
                    let mut ack_seq = 1u32;

                    loop {
                        tokio::select! {
                            _ = drop_rx.recv() => break,
                            Ok(()) = wake_rx.recv() => {
                                let tickle = mc_host_frame(&[PUSH_MSG_WAITING]);
                                if w.write_all(&tickle).await.is_err() {
                                    break;
                                }
                            }
                            got = r.read(&mut buf) => {
                                let Ok(n) = got else { break };
                                if n == 0 { break; }
                                acc.extend_from_slice(&buf[..n]);
                                while let Some(cmd) = pop_mc_client_frame(&mut acc) {
                                    let Some(&op) = cmd.first() else { continue };
                                    match op {
                                        CMD_DEVICE_QUERY => {
                                            let mut dev = vec![RESP_DEVICE_INFO, 13, 175, max_channels];
                                            dev.extend_from_slice(&0u32.to_le_bytes());
                                            dev.extend_from_slice(b"06-Jun-2026\0");
                                            let mut model = [0u8; 40];
                                            model[..9].copy_from_slice(b"Heltec V3");
                                            dev.extend_from_slice(&model);
                                            let mut ver = [0u8; 20];
                                            ver[..7].copy_from_slice(b"v1.19.0");
                                            dev.extend_from_slice(&ver);
                                            dev.push(0);
                                            dev.push(1);
                                            if w.write_all(&mc_host_frame(&dev)).await.is_err() { return; }
                                        }
                                        CMD_APP_START => {
                                            let mut si = vec![RESP_SELF_INFO, 1, 20, 22];
                                            si.extend_from_slice(&self_pubkey);
                                            si.extend_from_slice(&0i32.to_le_bytes());
                                            si.extend_from_slice(&0i32.to_le_bytes());
                                            si.extend_from_slice(&[0, 0, 0x15, 0]);
                                            si.extend_from_slice(&869_618u32.to_le_bytes());
                                            si.extend_from_slice(&62_500u32.to_le_bytes());
                                            si.push(8);
                                            si.push(5);
                                            si.extend_from_slice(b"FakeMC");
                                            if w.write_all(&mc_host_frame(&si)).await.is_err() { return; }
                                        }
                                        CMD_GET_CONTACTS => {
                                            let mut start = vec![RESP_CONTACTS_START];
                                            start.extend_from_slice(&(contacts.len() as u32).to_le_bytes());
                                            if w.write_all(&mc_host_frame(&start)).await.is_err() { return; }
                                            for (pk, name) in &contacts {
                                                let mut c = vec![RESP_CONTACT];
                                                c.extend_from_slice(pk);
                                                c.push(1);
                                                c.push(0);
                                                c.push(0xff);
                                                c.extend_from_slice(&[0u8; 64]);
                                                let mut nb = [0u8; 32];
                                                let nbytes = name.as_bytes();
                                                let copy_len = nbytes.len().min(32);
                                                nb[..copy_len].copy_from_slice(&nbytes[..copy_len]);
                                                c.extend_from_slice(&nb);
                                                c.extend_from_slice(&0u32.to_le_bytes());
                                                c.extend_from_slice(&0i32.to_le_bytes());
                                                c.extend_from_slice(&0i32.to_le_bytes());
                                                c.extend_from_slice(&1u32.to_le_bytes());
                                                if w.write_all(&mc_host_frame(&c)).await.is_err() { return; }
                                            }
                                            let end = vec![RESP_END_OF_CONTACTS, 1, 0, 0, 0];
                                            if w.write_all(&mc_host_frame(&end)).await.is_err() { return; }
                                        }
                                        CMD_SYNC_NEXT_MESSAGE => {
                                            let next = pending.lock().await.pop_front();
                                            let frame = next.unwrap_or_else(|| vec![RESP_NO_MORE_MESSAGES]);
                                            if w.write_all(&mc_host_frame(&frame)).await.is_err() { return; }
                                        }
                                        CMD_SEND_TXT_MSG => {
                                            let prefix: [u8; 6] = cmd[7..13].try_into().unwrap();
                                            let text = String::from_utf8_lossy(&cmd[13..]).to_string();
                                            dms.lock().await.push((prefix, text));
                                            let tag = ack_seq;
                                            ack_seq += 1;
                                            let mut sent = vec![RESP_SENT, 1];
                                            sent.extend_from_slice(&tag.to_le_bytes());
                                            sent.extend_from_slice(&1200u32.to_le_bytes());
                                            if w.write_all(&mc_host_frame(&sent)).await.is_err() { return; }

                                            let mut conf = vec![PUSH_SEND_CONFIRMED];
                                            conf.extend_from_slice(&tag.to_le_bytes());
                                            conf.extend_from_slice(&150u32.to_le_bytes());
                                            if w.write_all(&mc_host_frame(&conf)).await.is_err() { return; }
                                        }
                                        CMD_SEND_CHANNEL_TXT_MSG => {
                                            let ch = cmd[2];
                                            let text = String::from_utf8_lossy(&cmd[7..]).to_string();
                                            chs.lock().await.push((ch, text));
                                            if w.write_all(&mc_host_frame(&[RESP_OK])).await.is_err() { return; }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });

        // Silence unused import warning for McDeframer while checking test client framing symmetry.
        let _ = McDeframer::default();

        Self {
            addr,
            received_dms,
            received_channels,
            pending_msgs,
            wake_tx,
            drop_tx,
            conns,
        }
    }

    async fn inject_dm_v3(&self, prefix: [u8; 6], ts: u32, text: &str) {
        let mut msg = vec![RESP_CONTACT_MSG_V3, (-12i8) as u8, 0, 0];
        msg.extend_from_slice(&prefix);
        msg.push(0xff);
        msg.push(TXT_TYPE_PLAIN);
        msg.extend_from_slice(&ts.to_le_bytes());
        msg.extend_from_slice(text.as_bytes());
        self.pending_msgs.lock().await.push_back(msg);
        let _ = self.wake_tx.send(());
    }

    async fn inject_channel_v3(&self, ch: u8, ts: u32, text: &str) {
        let mut msg = vec![
            RESP_CHANNEL_MSG_V3,
            (-8i8) as u8,
            0,
            0,
            ch,
            0xff,
            TXT_TYPE_PLAIN,
        ];
        msg.extend_from_slice(&ts.to_le_bytes());
        msg.extend_from_slice(text.as_bytes());
        self.pending_msgs.lock().await.push_back(msg);
        let _ = self.wake_tx.send(());
    }
}

fn mc_host_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(b'>');
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn pop_mc_client_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let start = buf.iter().position(|&b| b == b'<')?;
    buf.drain(..start);
    if buf.len() < 3 {
        return None;
    }
    let len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    if buf.len() < 3 + len {
        return None;
    }
    let payload = buf[3..3 + len].to_vec();
    buf.drain(..3 + len);
    Some(payload)
}

// ------------------------------------------------------------------ In-process NIP-01 relay

struct FakeRelay {
    url: String,
    events: Arc<Mutex<Vec<NostrEvent>>>,
    tx: broadcast::Sender<NostrEvent>,
    auth_count: Arc<AtomicUsize>,
}

impl FakeRelay {
    async fn start() -> Self {
        Self::start_inner(false).await
    }

    async fn start_with_nip42() -> Self {
        Self::start_inner(true).await
    }

    async fn start_inner(require_auth: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (tx, _) = broadcast::channel::<NostrEvent>(128);
        let auth_count = Arc::new(AtomicUsize::new(0));

        let events_cl = events.clone();
        let tx_cl = tx.clone();
        let auth_cl = auth_count.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let events = events_cl.clone();
                let tx = tx_cl.clone();
                let auth_count = auth_cl.clone();
                let mut rx = tx.subscribe();

                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let (mut write, mut read) = ws.split();
                    let mut subs: Vec<(String, Value)> = Vec::new();
                    let mut authed = !require_auth;
                    let challenge = "wok-test-challenge";
                    if require_auth {
                        let challenge_msg = json!(["AUTH", challenge]);
                        if write
                            .send(WsMessage::text(challenge_msg.to_string()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }

                    loop {
                        tokio::select! {
                            Ok(ev) = rx.recv() => {
                                if !authed {
                                    continue;
                                }
                                for (sub_id, filter) in &subs {
                                    if matches_filter(&ev, filter) {
                                        let msg = json!(["EVENT", sub_id, ev]);
                                        if write.send(WsMessage::text(msg.to_string())).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            got = read.next() => {
                                let Some(Ok(frame)) = got else { break };
                                let WsMessage::Text(text) = frame else { continue };
                                let Ok(arr) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                                match arr[0].as_str() {
                                    Some("AUTH") => {
                                        if let Ok(ev) = serde_json::from_value::<NostrEvent>(arr[1].clone()) {
                                            let id = ev.id.clone();
                                            let valid_chal = ev.tags.iter().any(|t| {
                                                t.first().map(String::as_str) == Some("challenge")
                                                    && t.get(1).map(String::as_str) == Some(challenge)
                                            });
                                            if ev.kind == KIND_AUTH && valid_chal && verify_event(&ev).is_ok() {
                                                authed = true;
                                                auth_count.fetch_add(1, Ordering::SeqCst);
                                                let ok = json!(["OK", id, true, ""]);
                                                let _ = write.send(WsMessage::text(ok.to_string())).await;
                                            } else {
                                                let ok = json!(["OK", id, false, "invalid-auth"]);
                                                let _ = write.send(WsMessage::text(ok.to_string())).await;
                                            }
                                        }
                                    }
                                    Some("EVENT") => {
                                        if let Ok(ev) = serde_json::from_value::<NostrEvent>(arr[1].clone()) {
                                            let id = ev.id.clone();
                                            if !authed {
                                                let ok = json!(["OK", id, false, "auth-required"]);
                                                let _ = write.send(WsMessage::text(ok.to_string())).await;
                                                continue;
                                            }
                                            events.lock().await.push(ev.clone());
                                            let _ = tx.send(ev);
                                            let ok = json!(["OK", id, true, ""]);
                                            let _ = write.send(WsMessage::text(ok.to_string())).await;
                                        }
                                    }
                                    Some("REQ") => {
                                        if let Some(sub_id) = arr[1].as_str() {
                                            if !authed {
                                                let closed = json!(["CLOSED", sub_id, "auth-required: Wok sheltered door"]);
                                                let _ = write.send(WsMessage::text(closed.to_string())).await;
                                                continue;
                                            }
                                            let filter = arr[2].clone();
                                            let snapshot = events.lock().await.clone();
                                            for ev in snapshot {
                                                if matches_filter(&ev, &filter) {
                                                    let msg = json!(["EVENT", sub_id, ev]);
                                                    let _ = write.send(WsMessage::text(msg.to_string())).await;
                                                }
                                            }
                                            let eose = json!(["EOSE", sub_id]);
                                            let _ = write.send(WsMessage::text(eose.to_string())).await;
                                            subs.retain(|(id, _)| id != sub_id);
                                            subs.push((sub_id.to_string(), filter));
                                        }
                                    }
                                    Some("CLOSE") => {
                                        if let Some(sub_id) = arr[1].as_str() {
                                            subs.retain(|(id, _)| id != sub_id);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                });
            }
        });

        Self {
            url,
            events,
            tx,
            auth_count,
        }
    }

    async fn publish(&self, ev: NostrEvent) {
        self.events.lock().await.push(ev.clone());
        let _ = self.tx.send(ev);
    }
}

fn matches_filter(ev: &NostrEvent, filter: &Value) -> bool {
    if let Some(kinds) = filter.get("kinds").and_then(Value::as_array) {
        if !kinds
            .iter()
            .filter_map(Value::as_u64)
            .any(|k| k == u64::from(ev.kind))
        {
            return false;
        }
    }
    if let Some(authors) = filter.get("authors").and_then(Value::as_array) {
        if !authors
            .iter()
            .filter_map(Value::as_str)
            .any(|a| a == ev.pubkey)
        {
            return false;
        }
    }
    if let Some(p_vals) = filter.get("#p").and_then(Value::as_array) {
        let wanted: Vec<&str> = p_vals.iter().filter_map(Value::as_str).collect();
        let has_p = ev.tags.iter().any(|t| {
            t.first().map(String::as_str) == Some("p")
                && t.get(1).is_some_and(|v| wanted.contains(&v.as_str()))
        });
        if !has_p {
            return false;
        }
    }
    if let Some(since) = filter.get("since").and_then(Value::as_u64) {
        if ev.created_at < since {
            return false;
        }
    }
    true
}

// ------------------------------------------------------------------ 7 E2E tests

#[tokio::test]
async fn e2e_local_mt_mc_two_way_dm_and_channels() {
    let tmp = TempDir::new("local-mt-mc");
    let state_path = tmp.path().join("state.json");

    let mt_self = 0x1000_0001u32;
    let alice_mt = 0x2000_0002u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];
    let alice_mc_prefix: [u8; 6] = alice_mc[..6].try_into().unwrap();

    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;

    let toml_cfg = format!(
        r#"
[bridge]
state_file = {:?}
max_chunks = 3

[meshtastic]
host = {:?}
send_gap_ms = 20

[meshcore]
host = {:?}
send_gap_ms = 20

[[direct_routes]]
name = "alice"
meshtastic_node = "!20000002"
meshcore_pubkey = {:?}
prefix = "[Alice] "

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 2
direction = "both"
prefix = "[Ops] "

[[channel_routes]]
name = "alerts"
meshtastic_channel = 3
meshcore_channel = 4
direction = "mt_to_mc"
prefix = "[Alert] "
"#,
        state_path,
        mt.addr,
        mc.addr,
        hex_encode(&alice_mc)
    );

    let cfg = Config::from_toml_str(&toml_cfg).unwrap();
    let handle = daemon::start(cfg).await.unwrap();

    wait_until(Duration::from_secs(5), || {
        mt.conns.load(Ordering::SeqCst) >= 1 && mc.conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1. MT DM -> MC DM
    mt.inject_dm(alice_mt, mt_self, 0xaa01, "from handheld");
    wait_until_async(Duration::from_secs(5), || async {
        !mc.received_dms.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mc.received_dms.lock().await[0],
        (alice_mc_prefix, "[Alice] from handheld".to_string())
    );

    // 2. MC V3 DM -> MT DM
    mc.inject_dm_v3(alice_mc_prefix, 1_700_000_100, "reply from meshcore")
        .await;
    wait_until_async(Duration::from_secs(5), || async {
        !mt.received.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mt.received.lock().await[0],
        (alice_mt, 0, "[Alice] reply from meshcore".to_string())
    );

    // 3. Bidirectional channel (MT ch 1 -> MC ch 2, MC ch 2 -> MT ch 1)
    mt.inject_channel(alice_mt, 1, 0xaa02, "ops ping");
    wait_until_async(Duration::from_secs(5), || async {
        !mc.received_channels.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mc.received_channels.lock().await[0],
        (2, "[Ops] ops ping".to_string())
    );

    mc.inject_channel_v3(2, 1_700_000_101, "ops pong").await;
    wait_until_async(Duration::from_secs(5), || async {
        mt.received.lock().await.len() >= 2
    })
    .await;
    assert_eq!(
        mt.received.lock().await[1],
        (BROADCAST, 1, "[Ops] ops pong".to_string())
    );

    // 4. Unidirectional mt_to_mc allows MT->MC and drops MC->MT
    mc.inject_channel_v3(4, 1_700_000_102, "should be dropped")
        .await;
    mt.inject_channel(alice_mt, 3, 0xaa03, "alert notice");
    wait_until_async(Duration::from_secs(5), || async {
        mc.received_channels.lock().await.len() >= 2
    })
    .await;
    assert_eq!(
        mc.received_channels.lock().await[1],
        (4, "[Alert] alert notice".to_string())
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(mt.received.lock().await.len(), 2);

    handle.shutdown().await.unwrap();
    assert!(state_path.exists());
}

#[tokio::test]
async fn e2e_restart_persists_dedup_and_refuses_corrupt_state() {
    let tmp = TempDir::new("restart-dedup");
    let state_path = tmp.path().join("state.json");

    let mt_self = 0x1000_0001u32;
    let alice_mt = 0x2000_0002u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];
    let alice_mc_prefix: [u8; 6] = alice_mc[..6].try_into().unwrap();

    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;

    let toml_cfg = format!(
        r#"
[bridge]
state_file = {:?}

[meshtastic]
host = {:?}
send_gap_ms = 20

[meshcore]
host = {:?}
send_gap_ms = 20

[[direct_routes]]
name = "alice"
meshtastic_node = "!20000002"
meshcore_pubkey = {:?}
"#,
        state_path,
        mt.addr,
        mc.addr,
        hex_encode(&alice_mc)
    );

    let cfg = Config::from_toml_str(&toml_cfg).unwrap();
    let h1 = daemon::start(cfg.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    mt.inject_dm(alice_mt, mt_self, 0xdd01, "once only");
    mc.inject_dm_v3(alice_mc_prefix, 1_700_000_200, "mc once")
        .await;

    wait_until_async(Duration::from_secs(5), || async {
        mc.received_dms.lock().await.len() == 1 && mt.received.lock().await.len() == 1
    })
    .await;
    h1.shutdown().await.unwrap();

    // Restart with the persisted state and replay the exact same packets.
    let h2 = daemon::start(cfg.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    mt.inject_dm(alice_mt, mt_self, 0xdd01, "once only");
    mc.inject_dm_v3(alice_mc_prefix, 1_700_000_200, "mc once")
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(mc.received_dms.lock().await.len(), 1);
    assert_eq!(mt.received.lock().await.len(), 1);
    h2.shutdown().await.unwrap();

    // Corrupt state file must be refused explicitly on startup.
    write_owner_only(&state_path, "{not valid json");
    assert!(daemon::start(cfg).await.is_err());
}

#[tokio::test]
async fn e2e_radio_tcp_drop_reconnects_and_resumes() {
    let mt_self = 0x1000_0001u32;
    let alice_mt = 0x2000_0002u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];

    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;

    let toml_cfg = format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[meshcore]
host = {:?}
send_gap_ms = 20

[[direct_routes]]
name = "alice"
meshtastic_node = "!20000002"
meshcore_pubkey = {:?}
"#,
        mt.addr,
        mc.addr,
        hex_encode(&alice_mc)
    );

    let cfg = Config::from_toml_str(&toml_cfg).unwrap();
    let handle = daemon::start(cfg).await.unwrap();

    wait_until(Duration::from_secs(5), || {
        mt.conns.load(Ordering::SeqCst) >= 1 && mc.conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    let _ = mt.drop_tx.send(());
    let _ = mc.drop_tx.send(());

    // Wait for automatic reconnect on both radios (backoff starts at 1s).
    wait_until(Duration::from_secs(5), || {
        mt.conns.load(Ordering::SeqCst) >= 2 && mc.conns.load(Ordering::SeqCst) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    mt.inject_dm(alice_mt, mt_self, 0xee01, "after reconnect");
    wait_until_async(Duration::from_secs(5), || async {
        !mc.received_dms.lock().await.is_empty()
    })
    .await;
    assert_eq!(mc.received_dms.lock().await[0].1, "[alice] after reconnect");

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_solo_radio_nostr_nip17_and_forged_wrap_rejection() {
    let tmp = TempDir::new("solo-nostr");
    let bridge_key_path = tmp.path().join("bridge.nsec");
    let bridge_root_sk = [0x01u8; 32];
    write_owner_only(&bridge_key_path, &encode_nsec(&bridge_root_sk));

    let bridge_persona = NsecTreeRoot::from_nsec_bytes(&bridge_root_sk)
        .unwrap()
        .derive_persona("intermesh", Some(0))
        .unwrap();

    let mut friend_sk = [0u8; 32];
    friend_sk[31] = 0x55;
    let friend_pk = pubkey_from_secret(&friend_sk).unwrap();
    let friend_npub = encode_npub(&friend_pk);

    let mt_self = 0x1000_0001u32;
    let friend_mt = 0x3000_0003u32;
    let mt = FakeMeshtastic::start(mt_self).await;
    let relay = FakeRelay::start().await;

    let toml_cfg = format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[nostr]
nsec_file = {:?}
relays = [{:?}]
allow_insecure_ws = true
derive_persona = "intermesh"
publish_linkage_proof = true

[[direct_routes]]
name = "friend"
meshtastic_node = "!30000003"
nostr_npub = {:?}
prefix = "[Friend] "
"#,
        mt.addr, bridge_key_path, relay.url, friend_npub
    );

    let cfg = Config::from_toml_str(&toml_cfg).unwrap();
    let handle = daemon::start(cfg).await.unwrap();
    assert_eq!(
        handle.nostr_npub.as_deref(),
        Some(bridge_persona.npub.as_str())
    );

    // Wait for startup NIP-78 linkage proof publication.
    wait_until_async(Duration::from_secs(5), || async {
        relay.events.lock().await.iter().any(|e| e.kind == 30078)
    })
    .await;

    // 1. Real NIP-17 DM from friend -> Meshtastic
    let wrap = gift_wrap(
        &friend_sk,
        &bridge_persona.public_key,
        "hi from nostr app",
        now_secs(),
    )
    .unwrap();
    relay.publish(wrap).await;

    wait_until_async(Duration::from_secs(5), || async {
        !mt.received.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mt.received.lock().await[0],
        (friend_mt, 0, "[Friend] hi from nostr app".to_string())
    );

    // 2. Forged/corrupted kind 1059 wrap must be rejected and never sent to Meshtastic.
    let mut bad_wrap = gift_wrap(
        &friend_sk,
        &bridge_persona.public_key,
        "tampered",
        now_secs(),
    )
    .unwrap();
    bad_wrap.content.push('X');
    relay.publish(bad_wrap).await;

    // 3. Meshtastic reply -> NIP-17 gift wrap published to relay
    mt.inject_dm(friend_mt, mt_self, 0x7701, "hi from radio");
    wait_until_async(Duration::from_secs(5), || async {
        relay
            .events
            .lock()
            .await
            .iter()
            .filter(|e| e.kind == KIND_GIFT_WRAP)
            .count()
            >= 3
    })
    .await;

    let mut unwrapped = None;
    for ev in relay
        .events
        .lock()
        .await
        .iter()
        .filter(|e| e.kind == KIND_GIFT_WRAP)
    {
        if let Ok(dm) = unwrap_gift_wrap(&friend_sk, ev) {
            unwrapped = Some(dm);
        }
    }
    let dm = unwrapped.expect("friend should unwrap reply from bridge");
    assert_eq!(dm.pubkey, bridge_persona.public_key);
    assert_eq!(dm.content, "[Friend] hi from radio");
    assert_eq!(mt.received.lock().await.len(), 1);

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_two_box_cross_country_mt_nostr_mc_with_derived_personas() {
    let tmp = TempDir::new("cross-country");
    let key_a_path = tmp.path().join("a.nsec");
    let key_b_path = tmp.path().join("b.nsec");
    let root_a = [0x12u8; 32];
    let root_b = [0x34u8; 32];
    write_owner_only(&key_a_path, &encode_nsec(&root_a));
    write_owner_only(&key_b_path, &encode_nsec(&root_b));

    let persona_a = NsecTreeRoot::from_nsec_bytes(&root_a)
        .unwrap()
        .derive_persona("intermesh", Some(0))
        .unwrap();
    let persona_b = NsecTreeRoot::from_nsec_bytes(&root_b)
        .unwrap()
        .derive_persona("intermesh", Some(0))
        .unwrap();

    let relay = FakeRelay::start().await;

    // Box A: Meshtastic side
    let mt_bridge_node = 0x1000_0001u32;
    let user_a_handheld = 0x4000_0004u32;
    let mt_a = FakeMeshtastic::start(mt_bridge_node).await;

    // Box B: MeshCore side
    let mc_bridge_pk = [0x88u8; 32];
    let friend_b_mc = [0x99u8; 32];
    let friend_b_prefix: [u8; 6] = friend_b_mc[..6].try_into().unwrap();
    let mc_b = FakeMeshCore::start(mc_bridge_pk, vec![(friend_b_mc, "Bob".into())]).await;

    let cfg_a = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[nostr]
nsec_file = {:?}
relays = [{:?}]
allow_insecure_ws = true
derive_persona = "intermesh"

[[direct_routes]]
name = "bob"
meshtastic_node = "!40000004"
nostr_npub = {:?}
prefix = "[Bob] "
"#,
        mt_a.addr, key_a_path, relay.url, persona_b.npub
    ))
    .unwrap();

    let cfg_b = Config::from_toml_str(&format!(
        r#"
[meshcore]
host = {:?}
send_gap_ms = 20

[nostr]
nsec_file = {:?}
relays = [{:?}]
allow_insecure_ws = true
derive_persona = "intermesh"

[[direct_routes]]
name = "alice"
meshcore_pubkey = {:?}
nostr_npub = {:?}
prefix = "[Alice] "
"#,
        mc_b.addr,
        key_b_path,
        relay.url,
        hex_encode(&friend_b_mc),
        persona_a.npub
    ))
    .unwrap();

    let handle_a = daemon::start(cfg_a).await.unwrap();
    let handle_b = daemon::start(cfg_b).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    // User A handheld (Meshtastic) -> Box A -> Nostr Relay -> Box B -> Friend B (MeshCore)
    mt_a.inject_dm(user_a_handheld, mt_bridge_node, 0x9001, "hello abroad");
    wait_until_async(Duration::from_secs(6), || async {
        !mc_b.received_dms.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mc_b.received_dms.lock().await[0],
        (friend_b_prefix, "[Alice] [Bob] hello abroad".to_string())
    );

    // Friend B (MeshCore) -> Box B -> Nostr Relay -> Box A -> User A handheld (Meshtastic)
    mc_b.inject_dm_v3(friend_b_prefix, 1_700_000_900, "received loud and clear")
        .await;
    wait_until_async(Duration::from_secs(6), || async {
        !mt_a.received.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mt_a.received.lock().await[0],
        (
            user_a_handheld,
            0,
            "[Bob] [Alice] received loud and clear".to_string()
        )
    );

    handle_a.shutdown().await.unwrap();
    handle_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_cli_keygen_derive_and_check_commands() {
    let bin = env!("CARGO_BIN_EXE_intermesh");
    let tmp = TempDir::new("cli-tests");
    let root_path = tmp.path().join("root.nsec");
    let child_path = tmp.path().join("child.nsec");

    // 1. keygen --out
    let keygen_out = Command::new(bin)
        .args(["keygen", "--out"])
        .arg(&root_path)
        .output()
        .expect("run keygen");
    assert!(keygen_out.status.success(), "{:?}", keygen_out);
    assert!(root_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&root_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. derive --persona intermesh --print-proof
    let derive_out = Command::new(bin)
        .args(["derive", "--persona", "intermesh", "--nsec-file"])
        .arg(&root_path)
        .args(["--out"])
        .arg(&child_path)
        .arg("--print-proof")
        .output()
        .expect("run derive");
    assert!(derive_out.status.success(), "{:?}", derive_out);
    let stdout = String::from_utf8_lossy(&derive_out.stdout);
    assert!(stdout.contains("child_npub: npub1"));
    assert!(stdout.contains("\"kind\":30078"));
    assert!(child_path.exists());

    // 3. check passes on live fake radios + relay
    let mt = FakeMeshtastic::start(0x1000_0001).await;
    let mc = FakeMeshCore::start([0x11u8; 32], Vec::new()).await;
    let relay = FakeRelay::start().await;

    let valid_cfg = tmp.path().join("valid.toml");
    let friend_npub = encode_npub(&[0x77u8; 32]);
    fs::write(
        &valid_cfg,
        format!(
            r#"
[meshtastic]
host = {:?}

[meshcore]
host = {:?}

[nostr]
nsec_file = {:?}
relays = [{:?}]
allow_insecure_ws = true
derive_persona = "intermesh"

[[direct_routes]]
name = "alice"
meshtastic_node = "!20000002"
meshcore_pubkey = "222222222222"
nostr_npub = {:?}
"#,
            mt.addr, mc.addr, root_path, relay.url, friend_npub
        ),
    )
    .unwrap();

    // Run blocking std::process::Command inside spawn_blocking so tokio fake servers stay responsive.
    let bin_owned = bin.to_string();
    let valid_cfg_cl = valid_cfg.clone();
    let check_ok = tokio::task::spawn_blocking(move || {
        Command::new(&bin_owned)
            .args(["check", "--config"])
            .arg(&valid_cfg_cl)
            .output()
            .expect("run check")
    })
    .await
    .unwrap();
    let check_stdout = String::from_utf8_lossy(&check_ok.stdout);
    assert!(check_ok.status.success(), "check stdout: {check_stdout}");
    assert!(check_stdout.contains("[PASS] meshtastic:"));
    assert!(check_stdout.contains("[PASS] meshcore:"));
    assert!(check_stdout.contains("[PASS] nostr:"));

    // 4. check fails on open 0644 permissions on nsec_file
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root_path, fs::Permissions::from_mode(0o644)).unwrap();
        let check_perms = Command::new(bin)
            .args(["check", "--config"])
            .arg(&valid_cfg)
            .output()
            .expect("run check bad perms");
        assert!(!check_perms.status.success());
        let out = String::from_utf8_lossy(&check_perms.stdout);
        assert!(out.contains("chmod 600"), "stdout: {out}");
    }

    // 5. check fails on unreachable TCP endpoint
    let bad_cfg = tmp.path().join("unreachable.toml");
    fs::write(
        &bad_cfg,
        r#"
[meshtastic]
host = "127.0.0.1:9"

[meshcore]
host = "127.0.0.1:9"

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 1
"#,
    )
    .unwrap();
    let check_fail = Command::new(bin)
        .args(["check", "--config"])
        .arg(&bad_cfg)
        .output()
        .expect("run check unreachable");
    assert!(!check_fail.status.success());
}

#[tokio::test]
async fn e2e_airtime_cap_and_chunk_limit_flood_protection() {
    let mt_self = 0x1000_0001u32;
    let alice_mt = 0x2000_0002u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];

    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;

    // Tight MeshCore airtime cap (~1101ms per 88-byte DM at EU/UK Narrow CR 4/8) allows 1 DM and blocks the 2nd.
    let toml_cfg = format!(
        r#"
[bridge]
max_chunks = 2
per_source_per_min = 20
global_per_min = 50

[meshtastic]
host = {:?}
send_gap_ms = 10

[meshcore]
host = {:?}
send_gap_ms = 10
airtime_cap_ms_per_hour = 1400

[[direct_routes]]
name = "alice"
meshtastic_node = "!20000002"
meshcore_pubkey = {:?}
"#,
        mt.addr,
        mc.addr,
        hex_encode(&alice_mc)
    );

    let cfg = Config::from_toml_str(&toml_cfg).unwrap();
    let handle = daemon::start(cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1. Oversize message (> 2 chunks of 160 bytes) is dropped by FormatError without sending.
    mt.inject_dm(alice_mt, mt_self, 0xaa10, &"z".repeat(400));

    // 2. Two short DMs: first fits within 350ms cap, second exceeds 350ms cap and is dropped.
    mt.inject_dm(alice_mt, mt_self, 0xaa11, &"a".repeat(80));
    mt.inject_dm(alice_mt, mt_self, 0xaa12, &"b".repeat(80));

    wait_until_async(Duration::from_secs(5), || async {
        !mc.received_dms.lock().await.is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(mc.received_dms.lock().await.len(), 1);
    assert!(mc.received_dms.lock().await[0].1.contains(&"a".repeat(80)));

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_check_validates_meshcore_max_channels() {
    let bin = env!("CARGO_BIN_EXE_intermesh");
    let tmp = TempDir::new("max-channels");

    let mt = FakeMeshtastic::start(0x1000_0001).await;
    let mc40 = FakeMeshCore::start_with_max_channels([0x11u8; 32], Vec::new(), 40).await;
    let mc1 = FakeMeshCore::start_with_max_channels([0x12u8; 32], Vec::new(), 1).await;

    let ok_cfg = tmp.path().join("ok-ch12.toml");
    fs::write(
        &ok_cfg,
        format!(
            r#"
[meshtastic]
host = {:?}

[meshcore]
host = {:?}

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 12
"#,
            mt.addr, mc40.addr
        ),
    )
    .unwrap();

    let ok_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["check", "--config"])
            .arg(&ok_cfg)
            .output()
            .expect("run check ok")
    })
    .await
    .unwrap();
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(ok_out.status.success(), "stdout: {ok_stdout}");
    assert!(
        ok_stdout.contains("[PASS] meshcore:"),
        "stdout: {ok_stdout}"
    );
    assert!(ok_stdout.contains("max_channels=40"), "stdout: {ok_stdout}");

    let bad_cfg = tmp.path().join("bad-ch1-on-1slot.toml");
    fs::write(
        &bad_cfg,
        format!(
            r#"
[meshtastic]
host = {:?}

[meshcore]
host = {:?}

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 1
"#,
            mt.addr, mc1.addr
        ),
    )
    .unwrap();

    let bad_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["check", "--config"])
            .arg(&bad_cfg)
            .output()
            .expect("run check bad")
    })
    .await
    .unwrap();
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    assert!(!bad_out.status.success(), "stdout: {bad_stdout}");
    assert!(
        bad_stdout.contains("max_channels=1"),
        "stdout: {bad_stdout}"
    );
}

#[tokio::test]
async fn e2e_shipped_examples_and_tilde_expansion_validate() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let local_mt_mc = fs::read_to_string(repo_root.join("examples/local-mt-mc.toml"))
        .expect("read examples/local-mt-mc.toml");
    Config::from_toml_str(&local_mt_mc).expect("examples/local-mt-mc.toml should validate");

    let tmp = TempDir::new("examples-tilde");
    let config_dir = tmp.path().join(".config/intermesh");
    fs::create_dir_all(&config_dir).expect("create .config/intermesh");
    let nsec_path = config_dir.join("bridge.nsec");
    let nsec = encode_nsec(&generate_secret());
    fs::write(&nsec_path, format!("{}\n", *nsec)).expect("write bridge.nsec");
    let link_path = config_dir.join("kithmoot-link.txt");
    fs::write(&link_path, "https://kithmoot.app/j/#test-link\n").expect("write kithmoot-link.txt");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&nsec_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        fs::set_permissions(&link_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }

    let bin = env!("CARGO_BIN_EXE_intermesh");
    for (name, rel_path) in [
        ("cross-country-nostr", "examples/cross-country-nostr.toml"),
        ("meshcore-nostr", "examples/meshcore-nostr.toml"),
        ("kithmoot-room-bridge", "examples/kithmoot-room-bridge.toml"),
        ("wok-private-relay", "examples/wok-private-relay.toml"),
        (
            "multi-contact-aliases",
            "examples/multi-contact-aliases.toml",
        ),
    ] {
        let raw = fs::read_to_string(repo_root.join(rel_path)).expect("read example");
        let cfg_path = tmp.path().join(format!("{name}.toml"));
        fs::write(&cfg_path, raw).expect("write copied example");

        let home = tmp.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .args(["check", "--config"])
                .arg(&cfg_path)
                .env("HOME", &home)
                .output()
                .expect("run intermesh check")
        })
        .await
        .unwrap();

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("[PASS] config: valid"),
            "{name} stdout:\n{stdout}"
        );
        assert!(
            stdout.contains("[PASS] state: ready"),
            "{name} stdout:\n{stdout}"
        );
        assert!(
            !stdout.contains("cannot be accessed") && !stdout.contains("too open"),
            "{name} unexpectedly failed nsec permissions/tilde check:\n{stdout}"
        );
    }
}

#[tokio::test]
async fn e2e_cli_ports_probe_status_init_and_check_json() {
    let tmp = TempDir::new("cli-ops");
    let bin = env!("CARGO_BIN_EXE_intermesh");

    let mt_self = 0x1000_0001u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];
    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;

    // 1. ports --json
    let ports_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["ports", "--json"])
            .output()
            .expect("run ports")
    })
    .await
    .unwrap();
    assert!(ports_out.status.success());
    let ports_json: Value = serde_json::from_slice(&ports_out.stdout).expect("ports json");
    assert!(ports_json.get("ports").and_then(Value::as_array).is_some());

    // 2. probe --meshtastic --json
    let mt_addr = mt.addr.clone();
    let mt_probe_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["probe", "--meshtastic", &mt_addr, "--json"])
            .output()
            .expect("probe mt")
    })
    .await
    .unwrap();
    assert!(
        mt_probe_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mt_probe_out.stderr)
    );
    let mt_probe_json: Value = serde_json::from_slice(&mt_probe_out.stdout).expect("mt probe json");
    assert_eq!(mt_probe_json["node_id"], "!10000001");
    assert_eq!(mt_probe_json["nodes"][0]["short_name"], "FAKE");

    // 3. probe --meshcore --json
    let mc_addr = mc.addr.clone();
    let mc_probe_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["probe", "--meshcore", &mc_addr, "--json"])
            .output()
            .expect("probe mc")
    })
    .await
    .unwrap();
    assert!(
        mc_probe_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mc_probe_out.stderr)
    );
    let mc_probe_json: Value = serde_json::from_slice(&mc_probe_out.stdout).expect("mc probe json");
    assert_eq!(mc_probe_json["model"], "Heltec V3");
    assert_eq!(mc_probe_json["max_channels"], 40);
    assert_eq!(mc_probe_json["contacts"][0]["name"], "Alice");

    // 4. init across all 4 modes creates 0600 valid TOML files
    for (mode, filename) in [
        ("local", "local.toml"),
        ("solo-mt", "solo-mt.toml"),
        ("solo-mc", "solo-mc.toml"),
        ("cross-country", "cross.toml"),
    ] {
        let out_cfg = tmp.path().join(filename);
        let out_cfg_arg = out_cfg.clone();
        let mode_owned = mode.to_string();
        let init_out = tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .args(["init", "--mode", &mode_owned, "--out"])
                .arg(&out_cfg_arg)
                .output()
                .expect("run init")
        })
        .await
        .unwrap();
        assert!(init_out.status.success(), "init failed for {mode}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = fs::metadata(&out_cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(perm, 0o600);
        }
    }

    // 5. check --json emits [WARN] when MeshCore peer prefix is absent from contacts, and status --json works
    let state_path = tmp.path().join("status-state.json");
    let warn_cfg = tmp.path().join("warn-check.toml");
    fs::write(
        &warn_cfg,
        format!(
            r#"
[bridge]
state_file = {:?}

[meshtastic]
host = {:?}

[meshcore]
host = {:?}

[[direct_routes]]
name = "missing-peer"
meshtastic_node = "!20000002"
meshcore_pubkey = "999999999999"
"#,
            state_path, mt.addr, mc.addr
        ),
    )
    .unwrap();

    let warn_cfg_arg = warn_cfg.clone();
    let check_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["check", "--config"])
            .arg(&warn_cfg_arg)
            .args(["--verbose", "--json"])
            .output()
            .expect("check json")
    })
    .await
    .unwrap();
    assert!(check_out.status.success());
    let check_json: Value = serde_json::from_slice(&check_out.stdout).expect("check json");
    assert_eq!(check_json["ok"], true);
    assert_eq!(
        check_json["warnings"].as_array().map(Vec::len),
        Some(1),
        "expected missing contact warning: {check_json}"
    );

    // 6. status --json reports dedup and rolling airtime
    let status_cfg_arg = warn_cfg.clone();
    let status_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["status", "--config"])
            .arg(&status_cfg_arg)
            .arg("--json")
            .output()
            .expect("status json")
    })
    .await
    .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status json");
    assert_eq!(status_json["routes"]["direct"], 1);
    assert_eq!(status_json["dedup"]["total"], 0);
    assert_eq!(
        status_json["meshtastic_airtime"]["cap_ms_per_hour"],
        180_000
    );
    assert_eq!(status_json["meshcore_airtime"]["cap_ms_per_hour"], 180_000);

    // 7. keygen --json & derive --json
    let root_nsec = tmp.path().join("json-root.nsec");
    let root_arg = root_nsec.clone();
    let kg_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["keygen", "--out"])
            .arg(&root_arg)
            .arg("--json")
            .output()
            .expect("keygen json")
    })
    .await
    .unwrap();
    assert!(kg_out.status.success());
    let kg_json: Value = serde_json::from_slice(&kg_out.stdout).expect("keygen json");
    assert!(kg_json["npub"].as_str().unwrap().starts_with("npub1"));
    assert!(kg_json.get("nsec").is_none());

    let drv_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["derive", "--persona", "intermesh", "--nsec-file"])
            .arg(&root_nsec)
            .args(["--print-proof", "--json"])
            .output()
            .expect("derive json")
    })
    .await
    .unwrap();
    assert!(drv_out.status.success());
    let drv_json: Value = serde_json::from_slice(&drv_out.stdout).expect("derive json");
    assert!(drv_json["child_npub"]
        .as_str()
        .unwrap()
        .starts_with("npub1"));
    assert_eq!(drv_json["nip78_proof_event"]["kind"], 30078);
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_sigterm_flushes_state_cleanly() {
    let tmp = TempDir::new("sigterm");
    let state_path = tmp.path().join("state.json");
    let cfg_path = tmp.path().join("cfg.toml");
    let mt = FakeMeshtastic::start(0x1000_0001).await;
    let mc = FakeMeshCore::start([0x11u8; 32], Vec::new()).await;

    fs::write(
        &cfg_path,
        format!(
            r#"
[bridge]
state_file = {:?}

[meshtastic]
host = {:?}

[meshcore]
host = {:?}

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 1
"#,
            state_path, mt.addr, mc.addr
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_intermesh");
    let child = Command::new(bin)
        .args(["run", "--config"])
        .arg(&cfg_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn intermesh run");

    wait_until(Duration::from_secs(5), || {
        mt.conns.load(Ordering::SeqCst) >= 1 && mc.conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let output = tokio::task::spawn_blocking(move || child.wait_with_output().expect("wait child"))
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr:\n{stderr}");
    assert!(stderr.contains("daemon_stopped"), "stderr:\n{stderr}");
    assert!(state_path.exists());
}

#[tokio::test]
async fn e2e_wok_nip42_auth_required_relay() {
    let tmp = TempDir::new("wok-nip42");
    let bridge_nsec = tmp.path().join("bridge.nsec");
    let bridge_sk = generate_secret();
    let bridge_pk = pubkey_from_secret(&bridge_sk).unwrap();
    write_owner_only(&bridge_nsec, &format!("{}\n", *encode_nsec(&bridge_sk)));

    let friend_sk = generate_secret();
    let friend_pk = pubkey_from_secret(&friend_sk).unwrap();
    let friend_npub = encode_npub(&friend_pk);

    let mt = FakeMeshtastic::start(0x1000_0001).await;
    let relay = FakeRelay::start_with_nip42().await;

    // 1. With allow_nip42_auth = false, bridge never discloses identity via AUTH.
    let no_auth_cfg = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[nostr]
nsec_file = {:?}
allow_insecure_ws = true
allow_nip42_auth = false
use_nip65 = false
relays = [{:?}]

[[direct_routes]]
name = "friend"
meshtastic_node = "!20000002"
nostr_npub = {:?}
"#,
        mt.addr, bridge_nsec, relay.url, friend_npub
    ))
    .unwrap();

    let h1 = daemon::start(no_auth_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(relay.auth_count.load(Ordering::SeqCst), 0);
    h1.shutdown().await.unwrap();

    // 2. With allow_nip42_auth = true, bridge authenticates and delivers inbound NIP-17 DM to radio.
    let auth_cfg = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[nostr]
nsec_file = {:?}
allow_insecure_ws = true
allow_nip42_auth = true
use_nip65 = false
relays = [{:?}]

[[direct_routes]]
name = "friend"
meshtastic_node = "!20000002"
nostr_npub = {:?}
prefix = "[Wok] "
"#,
        mt.addr, bridge_nsec, relay.url, friend_npub
    ))
    .unwrap();

    let h2 = daemon::start(auth_cfg).await.unwrap();
    wait_until(Duration::from_secs(5), || {
        relay.auth_count.load(Ordering::SeqCst) >= 1 && mt.conns.load(Ordering::SeqCst) >= 2
    })
    .await;

    let wrap = gift_wrap(&friend_sk, &bridge_pk, "via sheltered wok", now_secs()).unwrap();
    relay.publish(wrap).await;

    wait_until_async(Duration::from_secs(5), || async {
        !mt.received.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mt.received.lock().await[0],
        (0x2000_0002, 0, "[Wok] via sheltered wok".to_string())
    );
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_kithmoot_stdio_room_bridge_round_trip() {
    let tmp = TempDir::new("kithmoot-stdio");
    let link_path = tmp.path().join("link.txt");
    let capture_path = tmp.path().join("stdio-captured.jsonl");
    let script_path = tmp.path().join("mock-kithmoot-agent.py");
    write_owner_only(&link_path, "https://kithmoot.app/j/#test-room\n");

    let py_script = r#"
import json, os, sys

assert os.environ.get("KITHMOOT_LINK") == "https://kithmoot.app/j/#test-room"
cap = sys.argv[1]
with open(cap, "w", encoding="utf-8") as f:
    f.write(json.dumps({"event": "started"}) + "\n")

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

emit({"type": "ready", "protocolVersion": 1, "participant": "km-bot", "device": "dev1", "room": "r1", "url": "https://kithmoot.app/j/#test-room", "hosting": False})
# Self-echo must be ignored
emit({"type": "chat", "id": "self-1", "from": "km-bot", "name": "MeshBridge", "text": "ignore me", "sentAt": 1700000001000})
# Inbound room chat must bridge to radio
emit({"type": "chat", "id": "room-1", "from": "km-alice", "name": "Alice", "text": "hello from kithmoot", "sentAt": 1700000002000})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    with open(cap, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    cmd = json.loads(line)
    if cmd.get("op") == "leave":
        break
"#;
    fs::write(&script_path, py_script).unwrap();

    let mt_self = 0x1000_0001u32;
    let alice_mt = 0x2000_0002u32;
    let mc_self = [0x11u8; 32];
    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, Vec::new()).await;

    let cfg = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[meshcore]
host = {:?}
send_gap_ms = 20

[kithmoot]
command = ["python3", {:?}, {:?}]
link_file = {:?}
send_gap_ms = 20

[[kithmoot_routes]]
name = "room-ops"
room_channel = "chat"
meshtastic_channel = 1
meshcore_channel = 2
direction = "both"
prefix = "[Room] "
"#,
        mt.addr,
        mc.addr,
        script_path.display().to_string(),
        capture_path.display().to_string(),
        link_path
    ))
    .unwrap();

    let handle = daemon::start(cfg).await.unwrap();

    // 1. KithMoot room message forwarded to Meshtastic ch 1 + MeshCore ch 2 (self-echo skipped)
    wait_until_async(Duration::from_secs(5), || async {
        !mt.received.lock().await.is_empty() && !mc.received_channels.lock().await.is_empty()
    })
    .await;
    assert_eq!(mt.received.lock().await.len(), 1);
    assert_eq!(
        mt.received.lock().await[0],
        (
            BROADCAST,
            1,
            "[Room] Alice: hello from kithmoot".to_string()
        )
    );
    assert_eq!(
        mc.received_channels.lock().await[0],
        (2, "[Room] Alice: hello from kithmoot".to_string())
    );

    // 2. Meshtastic ch 1 message forwarded to KithMoot stdio {"op":"say"}
    mt.inject_channel(alice_mt, 1, 0xbb01, "from lora radio");
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(&capture_path)
            .map(|s| s.contains("from lora radio"))
            .unwrap_or(false)
    })
    .await;

    handle.shutdown().await.unwrap();

    let captured = fs::read_to_string(&capture_path).unwrap();
    assert!(
        captured.contains("\"op\": \"say\"") || captured.contains("\"op\":\"say\""),
        "{captured}"
    );
    assert!(captured.contains("[Room] from lora radio"), "{captured}");
    assert!(captured.contains("\"op\":\"leave\""), "{captured}");
}

#[tokio::test]
async fn e2e_multi_contact_alias_addressing_across_mt_mc_and_nostr() {
    let tmp = TempDir::new("alias-contacts");
    let nsec_path = tmp.path().join("bridge.nsec");
    let bridge_sk = generate_secret();
    let bridge_pk = pubkey_from_secret(&bridge_sk).unwrap();
    write_owner_only(&nsec_path, &format!("{}\n", *encode_nsec(&bridge_sk)));

    let nostr_bob_sk = generate_secret();
    let nostr_bob_pk = pubkey_from_secret(&nostr_bob_sk).unwrap();
    let nostr_bob_npub = encode_npub(&nostr_bob_pk);

    let mt_self = 0x1000_0001u32;
    let op_mt = 0x2000_0010u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];
    let mut alice_mc_prefix = [0u8; 6];
    alice_mc_prefix.copy_from_slice(&alice_mc[..6]);

    let mt = FakeMeshtastic::start(mt_self).await;
    let mc = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;
    let relay = FakeRelay::start().await;

    let cfg = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[meshcore]
host = {:?}
send_gap_ms = 20

[nostr]
nsec_file = {:?}
allow_insecure_ws = true
use_nip65 = false
relays = [{:?}]

[[contacts]]
alias = "op"
meshtastic_node = "!20000010"
prefix = "[Op] "

[[contacts]]
alias = "alice"
meshcore_pubkey = {:?}
prefix = "[Alice] "

[[contacts]]
alias = "bob"
nostr_npub = {:?}
prefix = "[Bob] "
"#,
        mt.addr,
        mc.addr,
        nsec_path,
        relay.url,
        hex_encode(&alice_mc),
        nostr_bob_npub
    ))
    .unwrap();

    let handle = daemon::start(cfg).await.unwrap();
    wait_until(Duration::from_secs(5), || {
        mt.conns.load(Ordering::SeqCst) >= 1 && mc.conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Unauthorised Meshtastic stranger addressing @alice must be dropped.
    mt.inject_dm(0xdead_0007, mt_self, 0xc001, "@alice spoof");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(mc.received_dms.lock().await.is_empty());

    // 2. Authorised Meshtastic @alice DM reaches Alice on MeshCore with [Op] prefix.
    mt.inject_dm(op_mt, mt_self, 0xc002, "@alice check gate");
    wait_until_async(Duration::from_secs(5), || async {
        !mc.received_dms.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mc.received_dms.lock().await[0],
        (alice_mc_prefix, "[Op] check gate".to_string())
    );

    // 3. Alice on MeshCore sends "@bob: hello phone" -> reaches Bob over Nostr NIP-17.
    mc.inject_dm_v3(alice_mc_prefix, 1_700_000_010, "@bob: hello phone")
        .await;
    wait_until_async(Duration::from_secs(5), || async {
        relay
            .events
            .lock()
            .await
            .iter()
            .any(|e| e.kind == KIND_GIFT_WRAP)
    })
    .await;
    let wrap = relay
        .events
        .lock()
        .await
        .iter()
        .find(|e| e.kind == KIND_GIFT_WRAP)
        .unwrap()
        .clone();
    let dm = unwrap_gift_wrap(&nostr_bob_sk, &wrap).unwrap();
    assert_eq!(dm.pubkey, bridge_pk);
    assert_eq!(dm.content, "[Alice] hello phone");

    // 4. Bob on Nostr replies "@op: acknowledged" -> reaches operator on Meshtastic.
    let reply_wrap = gift_wrap(&nostr_bob_sk, &bridge_pk, "@op: acknowledged", now_secs()).unwrap();
    relay.publish(reply_wrap).await;
    wait_until_async(Duration::from_secs(5), || async {
        !mt.received.lock().await.is_empty()
    })
    .await;
    assert_eq!(
        mt.received.lock().await[0],
        (op_mt, 0, "[Bob] acknowledged".to_string())
    );

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn e2e_opt_in_meshtastic_position_and_telemetry_forwarding() {
    let mt_self = 0x1000_0001u32;
    let alice_mt = 0x2000_0002u32;
    let mc_self = [0x11u8; 32];
    let alice_mc = [0x22u8; 32];
    let mut alice_mc_prefix = [0u8; 6];
    alice_mc_prefix.copy_from_slice(&alice_mc[..6]);

    let mut pos_buf = Vec::new();
    pb::fixed32(&mut pos_buf, 1, 515_073_509i32 as u32);
    pb::fixed32(&mut pos_buf, 2, (-1_277_583i32) as u32);
    pb::uint(&mut pos_buf, 3, 45);

    let mut dm_buf = Vec::new();
    pb::uint(&mut dm_buf, 1, 91);
    pb::fixed32(&mut dm_buf, 2, 4.12f32.to_bits());
    let mut tel_buf = Vec::new();
    pb::bytes(&mut tel_buf, 2, &dm_buf);

    // 1. Default config drops position & telemetry even when channel route is active.
    let mt_off = FakeMeshtastic::start(mt_self).await;
    let mc_off = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;
    let cfg_off = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20

[meshcore]
host = {:?}
send_gap_ms = 20

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 2
prefix = "[Ops] "
"#,
        mt_off.addr, mc_off.addr
    ))
    .unwrap();
    let h_off = daemon::start(cfg_off).await.unwrap();
    wait_until(Duration::from_secs(5), || {
        mt_off.conns.load(Ordering::SeqCst) >= 1 && mc_off.conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    mt_off.inject_port(
        alice_mt,
        BROADCAST,
        1,
        0xd001,
        PORT_POSITION_APP,
        pos_buf.clone(),
    );
    mt_off.inject_port(
        alice_mt,
        BROADCAST,
        1,
        0xd002,
        PORT_TELEMETRY_APP,
        tel_buf.clone(),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(mc_off.received_channels.lock().await.is_empty());
    h_off.shutdown().await.unwrap();

    // 2. Opt-in config forwards 2-decimal rounded position + device metrics to MeshCore.
    let mt_on = FakeMeshtastic::start(mt_self).await;
    let mc_on = FakeMeshCore::start(mc_self, vec![(alice_mc, "Alice".into())]).await;
    let cfg_on = Config::from_toml_str(&format!(
        r#"
[meshtastic]
host = {:?}
send_gap_ms = 20
forward_position = true
position_precision_decimals = 2
forward_telemetry = true

[meshcore]
host = {:?}
send_gap_ms = 20

[[channel_routes]]
name = "ops"
meshtastic_channel = 1
meshcore_channel = 2
prefix = "[Ops] "
"#,
        mt_on.addr, mc_on.addr
    ))
    .unwrap();
    let h_on = daemon::start(cfg_on).await.unwrap();
    wait_until(Duration::from_secs(5), || {
        mt_on.conns.load(Ordering::SeqCst) >= 1 && mc_on.conns.load(Ordering::SeqCst) >= 1
    })
    .await;
    mt_on.inject_port(alice_mt, BROADCAST, 1, 0xd003, PORT_POSITION_APP, pos_buf);
    mt_on.inject_port(alice_mt, BROADCAST, 1, 0xd004, PORT_TELEMETRY_APP, tel_buf);

    wait_until_async(Duration::from_secs(5), || async {
        mc_on.received_channels.lock().await.len() >= 2
    })
    .await;
    let chs = mc_on.received_channels.lock().await.clone();
    assert_eq!(chs[0], (2, "[Ops] [pos] 51.51,-0.13 alt=45m".to_string()));
    assert_eq!(chs[1], (2, "[Ops] [tel] bat=91% 4.12V".to_string()));
    h_on.shutdown().await.unwrap();
}
