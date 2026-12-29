#![forbid(unsafe_code)]

use std::sync::Arc;

use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;

use intermesh_core::airtime::RateLimiter;
use intermesh_core::model::Message;
use intermesh_core::router::{DropReason, OutboundAction, RouteDecision, Router};

use crate::config::{load_nostr_identity, Config};
use crate::connectors::kithmoot::{self, KithMootOutbound};
use crate::connectors::meshcore::{self, MeshcoreOutbound};
use crate::connectors::meshtastic::{self, MeshtasticOutbound};
use crate::connectors::nostr::{self, NostrOutbound};
use crate::connectors::{log_event, now_ms, now_secs};
use crate::state::StateStore;

/// Running bridge daemon handle allowing graceful shutdown and state inspection.
pub struct DaemonHandle {
    shutdown_tx: watch::Sender<bool>,
    join: JoinHandle<Result<(), String>>,
    km_join: Option<JoinHandle<()>>,
    pub state: Arc<Mutex<StateStore>>,
    pub nostr_npub: Option<String>,
}

impl DaemonHandle {
    /// Signals all connectors and the router loop to stop and waits for final state flush.
    pub async fn shutdown(self) -> Result<(), String> {
        let _ = self.shutdown_tx.send(true);
        let res = self
            .join
            .await
            .map_err(|e| format!("daemon task join error: {e}"))?;
        if let Some(km) = self.km_join {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(4), km).await;
        }
        res
    }
}

/// Starts the `intermesh` daemon with validated configuration and durable state.
pub async fn start(cfg: Config) -> Result<DaemonHandle, String> {
    cfg.validate()?;
    let (direct_routes, channel_routes) = cfg.build_routes()?;
    let kithmoot_routes = cfg.build_kithmoot_routes()?;
    let contacts = cfg.build_contacts()?;

    let store = StateStore::open(cfg.bridge.state_file.clone())?;
    let dedup = store.restore_dedup(
        cfg.bridge.dedup_ttl_secs,
        cfg.bridge.dedup_max_entries,
        now_secs(),
    );
    let mut router = Router::new(
        direct_routes,
        channel_routes,
        cfg.bridge.max_chunks,
        dedup,
        RateLimiter::new(cfg.bridge.per_source_per_min, cfg.bridge.global_per_min),
    )
    .with_kithmoot_routes(kithmoot_routes)
    .with_contacts(contacts);

    let mut route_nostr_pubkeys: Vec<[u8; 32]> = cfg
        .direct_routes
        .iter()
        .filter_map(|r| r.nostr_npub.as_deref())
        .chain(cfg.contacts.iter().filter_map(|c| c.nostr_npub.as_deref()))
        .filter_map(|s| {
            let stripped = s.strip_prefix("nostr:").unwrap_or(s);
            intermesh_core::wire::nostr::decode_npub(stripped).ok()
        })
        .collect();
    route_nostr_pubkeys.sort_unstable();
    route_nostr_pubkeys.dedup();

    let (nostr_identity, nostr_npub) = match &cfg.nostr {
        Some(ncfg) => {
            let ident = load_nostr_identity(ncfg, now_secs())?;
            let npub = ident.npub.clone();
            (Some((ncfg.clone(), ident)), Some(npub))
        }
        None => (None, None),
    };

    let state = Arc::new(Mutex::new(store));
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Message>(256);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mt_tx = cfg.meshtastic.clone().map(|mt_cfg| {
        meshtastic::spawn(
            mt_cfg,
            inbound_tx.clone(),
            state.clone(),
            cfg.bridge.log_format,
            shutdown_rx.clone(),
        )
    });

    let mc_tx = cfg.meshcore.clone().map(|mc_cfg| {
        meshcore::spawn(
            mc_cfg,
            inbound_tx.clone(),
            state.clone(),
            cfg.bridge.log_format,
            shutdown_rx.clone(),
        )
    });

    let nostr_tx = nostr_identity.map(|(ncfg, ident)| {
        nostr::spawn(
            ncfg,
            ident,
            route_nostr_pubkeys,
            inbound_tx.clone(),
            state.clone(),
            cfg.bridge.log_format,
            shutdown_rx.clone(),
        )
    });

    let (km_tx, km_join) = match cfg.kithmoot.clone() {
        Some(km_cfg) => {
            let (tx, join) = kithmoot::spawn(
                km_cfg,
                inbound_tx.clone(),
                cfg.bridge.log_format,
                shutdown_rx.clone(),
            );
            (Some(tx), Some(join))
        }
        None => (None, None),
    };

    let log_fmt = cfg.bridge.log_format;
    let state_loop = state.clone();
    let mut loop_shutdown = shutdown_rx;

    let join = tokio::spawn(async move {
        log_event(log_fmt, "info", "daemon_started", "router loop active");

        loop {
            tokio::select! {
                _ = loop_shutdown.changed() => {
                    if *loop_shutdown.borrow() {
                        break;
                    }
                }
                maybe_msg = inbound_rx.recv() => {
                    let Some(msg) = maybe_msg else { break };
                    match router.route(&msg, now_ms()) {
                        RouteDecision::Deliver(actions) => {
                            {
                                let mut guard = state_loop.lock().await;
                                guard.state_mut().dedup = router.dedup().snapshot();
                                if let Err(err) = guard.save() {
                                    log_event(log_fmt, "error", "state_save_failed", &err);
                                }
                            }
                            dispatch_actions(
                                actions,
                                mt_tx.as_ref(),
                                mc_tx.as_ref(),
                                nostr_tx.as_ref(),
                                km_tx.as_ref(),
                                log_fmt,
                            )
                            .await;
                        }
                        RouteDecision::Dropped(reason) => {
                            let label = match &reason {
                                DropReason::Duplicate => "duplicate",
                                DropReason::NoRoute => "no_route",
                                DropReason::RateLimited => "rate_limited",
                                DropReason::LoopPrevented => "loop_prevented",
                                DropReason::FormatError(_) => "format_error",
                            };
                            log_event(
                                log_fmt,
                                "debug",
                                "route_dropped",
                                &format!("origin={} reason={label}", msg.origin_net()),
                            );
                        }
                    }
                }
            }
        }

        let mut guard = state_loop.lock().await;
        guard.state_mut().dedup = router.dedup().snapshot();
        guard.save()?;
        log_event(log_fmt, "info", "daemon_stopped", "state flushed");
        Ok(())
    });

    Ok(DaemonHandle {
        shutdown_tx,
        join,
        km_join,
        state,
        nostr_npub,
    })
}

async fn dispatch_actions(
    actions: Vec<OutboundAction>,
    mt_tx: Option<&mpsc::Sender<MeshtasticOutbound>>,
    mc_tx: Option<&mpsc::Sender<MeshcoreOutbound>>,
    nostr_tx: Option<&mpsc::Sender<NostrOutbound>>,
    km_tx: Option<&mpsc::Sender<KithMootOutbound>>,
    log_fmt: crate::config::LogFormat,
) {
    for action in actions {
        match action {
            OutboundAction::MeshtasticDm { to, chunks } => {
                if let Some(tx) = mt_tx {
                    for chunk in chunks {
                        let _ = tx.send(MeshtasticOutbound::Dm { to, text: chunk }).await;
                    }
                } else {
                    log_event(
                        log_fmt,
                        "warn",
                        "route_target_disabled",
                        "meshtastic disabled",
                    );
                }
            }
            OutboundAction::MeshtasticChannel { channel, chunks } => {
                if let Some(tx) = mt_tx {
                    for chunk in chunks {
                        let _ = tx
                            .send(MeshtasticOutbound::Channel {
                                channel,
                                text: chunk,
                            })
                            .await;
                    }
                } else {
                    log_event(
                        log_fmt,
                        "warn",
                        "route_target_disabled",
                        "meshtastic disabled",
                    );
                }
            }
            OutboundAction::MeshCoreDm {
                pubkey_prefix,
                chunks,
            } => {
                if let Some(tx) = mc_tx {
                    for chunk in chunks {
                        let _ = tx
                            .send(MeshcoreOutbound::Dm {
                                pubkey_prefix,
                                text: chunk,
                            })
                            .await;
                    }
                } else {
                    log_event(
                        log_fmt,
                        "warn",
                        "route_target_disabled",
                        "meshcore disabled",
                    );
                }
            }
            OutboundAction::MeshCoreChannel { channel, chunks } => {
                if let Some(tx) = mc_tx {
                    for chunk in chunks {
                        let _ = tx
                            .send(MeshcoreOutbound::Channel {
                                channel,
                                text: chunk,
                            })
                            .await;
                    }
                } else {
                    log_event(
                        log_fmt,
                        "warn",
                        "route_target_disabled",
                        "meshcore disabled",
                    );
                }
            }
            OutboundAction::NostrDm { recipient, content } => {
                if let Some(tx) = nostr_tx {
                    let _ = tx.send(NostrOutbound { recipient, content }).await;
                } else {
                    log_event(log_fmt, "warn", "route_target_disabled", "nostr disabled");
                }
            }
            OutboundAction::KithMootSay { channel, text } => {
                if let Some(tx) = km_tx {
                    let _ = tx.send(KithMootOutbound { channel, text }).await;
                } else {
                    log_event(
                        log_fmt,
                        "warn",
                        "route_target_disabled",
                        "kithmoot disabled",
                    );
                }
            }
        }
    }
}
