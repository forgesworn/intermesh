#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use zeroize::Zeroizing;

use intermesh_core::model::{ChannelKey, Message, Network, TextMessage};

use crate::config::{check_owner_only_file, KithMootConfig, LogFormat};
use crate::connectors::{log_event, now_secs};

#[derive(Debug, Clone)]
pub struct KithMootOutbound {
    pub channel: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KithMootProbe {
    pub command: String,
    pub workdir: Option<String>,
    pub link_configured: bool,
}

/// Validates KithMoot runtime configuration without joining a live room during preflight.
pub fn probe(cfg: &KithMootConfig) -> Result<KithMootProbe, String> {
    let exe = cfg
        .command
        .first()
        .ok_or_else(|| "kithmoot.command must not be empty".to_string())?;
    let exe_path = Path::new(exe);
    if exe.contains('/') && !exe_path.exists() {
        return Err(format!("kithmoot executable '{exe}' not found"));
    }

    if let Some(dir) = &cfg.workdir {
        if !dir.is_dir() {
            return Err(format!(
                "kithmoot.workdir '{}' does not exist or is not a directory",
                dir.display()
            ));
        }
    }

    let link_configured = load_room_link(cfg)?.is_some();
    Ok(KithMootProbe {
        command: cfg.command.join(" "),
        workdir: cfg.workdir.as_ref().map(|p| p.display().to_string()),
        link_configured,
    })
}

fn load_room_link(cfg: &KithMootConfig) -> Result<Option<Zeroizing<String>>, String> {
    match (&cfg.link_file, &cfg.link_env) {
        (Some(path), None) => {
            check_owner_only_file(path, "kithmoot.link_file")?;
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(format!("kithmoot.link_file '{}' is empty", path.display()));
            }
            Ok(Some(Zeroizing::new(trimmed)))
        }
        (None, Some(var)) => {
            let val = std::env::var(var)
                .map_err(|_| format!("environment variable '{var}' is not set"))?;
            let trimmed = val.trim().to_string();
            if trimmed.is_empty() {
                return Err(format!("environment variable '{var}' is empty"));
            }
            Ok(Some(Zeroizing::new(trimmed)))
        }
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err("kithmoot allows at most one of link_file or link_env".into()),
    }
}

/// Spawns the KithMoot `stdio` agent connector (`kithmoot-agent --brain stdio`) with reconnect backoff.
pub fn spawn(
    cfg: KithMootConfig,
    inbound_tx: mpsc::Sender<Message>,
    log_fmt: LogFormat,
    shutdown_rx: watch::Receiver<bool>,
) -> (mpsc::Sender<KithMootOutbound>, JoinHandle<()>) {
    let (out_tx, mut out_rx) = mpsc::channel::<KithMootOutbound>(128);

    let join = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        let mut outbox: VecDeque<KithMootOutbound> = VecDeque::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            run_process(
                &cfg,
                &inbound_tx,
                &mut out_rx,
                &mut outbox,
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
                "kithmoot_disconnected",
                "kithmoot stdio process exited; restarting after backoff",
            );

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

    (out_tx, join)
}

async fn run_process(
    cfg: &KithMootConfig,
    inbound_tx: &mpsc::Sender<Message>,
    out_rx: &mut mpsc::Receiver<KithMootOutbound>,
    outbox: &mut VecDeque<KithMootOutbound>,
    log_fmt: LogFormat,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let Some(exe) = cfg.command.first() else {
        return;
    };
    let link = match load_room_link(cfg) {
        Ok(l) => l,
        Err(err) => {
            log_event(log_fmt, "error", "kithmoot_config_error", &err);
            return;
        }
    };

    let mut cmd = Command::new(exe);
    cmd.args(&cfg.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    if let Some(dir) = &cfg.workdir {
        cmd.current_dir(dir);
    }
    if let Some(link_val) = &link {
        cmd.env("KITHMOOT_LINK", link_val.as_str());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            log_event(log_fmt, "warn", "kithmoot_spawn_failed", &err.to_string());
            return;
        }
    };
    drop(link);

    let Some(mut stdin) = child.stdin.take() else {
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        return;
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut self_participant: Option<String> = None;
    let mut ready = false;
    let mut next_send = Instant::now();
    let gap = Duration::from_millis(cfg.send_gap_ms);
    let mut shutdown = shutdown_rx.clone();

    loop {
        if *shutdown.borrow() {
            let _ = stdin.write_all(b"{\"op\":\"leave\"}\n").await;
            let _ = stdin.flush().await;
            drop(stdin);
            let _ = timeout(Duration::from_secs(3), child.wait()).await;
            return;
        }

        while ready && Instant::now() >= next_send {
            let Some(item) = outbox.pop_front() else {
                break;
            };
            let cmd_json = match &item.channel {
                Some(ch) if ch != "chat" => serde_json::json!({
                    "op": "say",
                    "channel": ch,
                    "text": item.text,
                }),
                _ => serde_json::json!({
                    "op": "say",
                    "text": item.text,
                }),
            };
            let line = format!("{cmd_json}\n");
            if stdin.write_all(line.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                outbox.push_front(item);
                let _ = child.wait().await;
                return;
            }
            log_event(
                log_fmt,
                "info",
                "kithmoot_say_sent",
                item.channel.as_deref().unwrap_or("chat"),
            );
            next_send = Instant::now() + gap;
        }

        let wait_send = ready && !outbox.is_empty() && next_send > Instant::now();
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let _ = stdin.write_all(b"{\"op\":\"leave\"}\n").await;
                    let _ = stdin.flush().await;
                    drop(stdin);
                    let _ = timeout(Duration::from_secs(3), child.wait()).await;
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
                    None => {
                        let _ = stdin.write_all(b"{\"op\":\"leave\"}\n").await;
                        let _ = stdin.flush().await;
                        let _ = child.wait().await;
                        return;
                    }
                }
            }
            _ = tokio::time::sleep_until(next_send), if wait_send => {}
            line_res = lines.next_line() => {
                match line_res {
                    Ok(Some(line)) => {
                        let Ok(val) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        match val.get("type").and_then(Value::as_str) {
                            Some("ready") => {
                                self_participant = val.get("participant").and_then(Value::as_str).map(ToString::to_string);
                                ready = true;
                                log_event(
                                    log_fmt,
                                    "info",
                                    "kithmoot_ready",
                                    self_participant.as_deref().unwrap_or("unknown"),
                                );
                            }
                            Some("chat") | Some("channel") => {
                                let Some(from) = val.get("from").and_then(Value::as_str) else {
                                    continue;
                                };
                                if self_participant.as_deref() == Some(from) {
                                    continue;
                                }
                                let Some(raw_text) = val.get("text").and_then(Value::as_str) else {
                                    continue;
                                };
                                if raw_text.is_empty() {
                                    continue;
                                }
                                let Some(msg_id) = val.get("id").and_then(Value::as_str) else {
                                    continue;
                                };
                                let ev_type = val.get("type").and_then(Value::as_str).unwrap_or("chat");
                                let room_channel = if ev_type == "channel" {
                                    val.get("channel")
                                        .and_then(Value::as_str)
                                        .unwrap_or("chat")
                                        .to_string()
                                } else {
                                    "chat".to_string()
                                };
                                let sender = val
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.trim().is_empty());
                                let formatted_text = match sender {
                                    Some(name) => format!("{name}: {raw_text}"),
                                    None => raw_text.to_string(),
                                };
                                let rx_time = val
                                    .get("sentAt")
                                    .and_then(Value::as_u64)
                                    .map_or_else(now_secs, |ms| if ms > 10_000_000_000 { ms / 1000 } else { ms });
                                let canon = Message::Text(TextMessage {
                                    from: None,
                                    channel: ChannelKey::Named(room_channel),
                                    text: formatted_text,
                                    origin_net: Network::KithMoot,
                                    origin_msg_id: msg_id.to_string(),
                                    rx_time,
                                });
                                let _ = inbound_tx.send(canon).await;
                            }
                            Some("error") => {
                                let msg = val.get("message").and_then(Value::as_str).unwrap_or("unknown");
                                log_event(log_fmt, "warn", "kithmoot_runtime_error", msg);
                            }
                            _ => {}
                        }
                    }
                    Ok(None) | Err(_) => {
                        let _ = child.wait().await;
                        return;
                    }
                }
            }
        }
    }
}
