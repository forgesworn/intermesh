//! Dual-mode message router for local MT↔MC and cross-country MT/MC↔Nostr bridging.

use crate::airtime::RateLimiter;
use crate::chunk::{chunk_text, format_prefixed};
use crate::dedup::DedupCache;
use crate::error::Error;
use crate::model::{CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage};
use crate::translate::meshcore::{prepare_meshcore_channel, prepare_meshcore_dm};
use crate::translate::meshtastic::{prepare_meshtastic_dm, MeshtasticTranslateOptions};
use crate::wire::meshtastic::MAX_PAYLOAD as MT_MAX_PAYLOAD;

/// Allowed traffic direction for a mapped radio channel route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Both,
    MtToMc,
    McToMt,
}

/// A configured 1:1 person/endpoint route spanning up to all three networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectRoute {
    pub name: String,
    pub meshtastic_node: Option<u32>,
    pub meshcore_pubkey: Option<[u8; 32]>,
    pub meshcore_prefix: Option<[u8; 6]>,
    pub nostr_pubkey: Option<[u8; 32]>,
    pub prefix: String,
}

impl DirectRoute {
    fn matches_sender(&self, id: &CanonicalId) -> bool {
        match id {
            CanonicalId::Meshtastic(n) => self.meshtastic_node == Some(*n),
            CanonicalId::MeshCoreFull(full) => {
                if self.meshcore_pubkey == Some(*full) {
                    return true;
                }
                self.meshcore_prefix
                    .is_some_and(|prefix| full[..6] == prefix)
            }
            CanonicalId::MeshCorePrefix(prefix) => {
                if self.meshcore_prefix == Some(*prefix) {
                    return true;
                }
                self.meshcore_pubkey
                    .is_some_and(|full| full[..6] == *prefix)
            }
            CanonicalId::Nostr(pk) => self.nostr_pubkey == Some(*pk),
        }
    }

    fn effective_meshcore_prefix(&self) -> Option<[u8; 6]> {
        self.meshcore_prefix.or_else(|| {
            self.meshcore_pubkey.map(|full| {
                let mut prefix = [0u8; 6];
                prefix.copy_from_slice(&full[..6]);
                prefix
            })
        })
    }
}

/// A configured private-channel mapping between Meshtastic and MeshCore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRoute {
    pub name: String,
    pub meshtastic_channel: u32,
    pub meshcore_channel: u8,
    pub direction: Direction,
    pub prefix: String,
}

/// Action produced by the router for a target connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundAction {
    MeshtasticDm {
        to: u32,
        chunks: Vec<String>,
    },
    MeshtasticChannel {
        channel: u32,
        chunks: Vec<String>,
    },
    MeshCoreDm {
        pubkey_prefix: [u8; 6],
        chunks: Vec<String>,
    },
    MeshCoreChannel {
        channel: u8,
        chunks: Vec<String>,
    },
    NostrDm {
        recipient: [u8; 32],
        content: String,
    },
}

/// Reason a message was not forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReason {
    Duplicate,
    NoRoute,
    RateLimited,
    LoopPrevented,
    FormatError(Error),
}

/// Routing outcome for one canonical message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Deliver(Vec<OutboundAction>),
    Dropped(DropReason),
}

/// Stateful pure router handling route lookup, prefixing, chunking, dedup, and flood control.
#[derive(Debug, Clone)]
pub struct Router {
    direct_routes: Vec<DirectRoute>,
    channel_routes: Vec<ChannelRoute>,
    max_chunks: usize,
    dedup: DedupCache,
    rate_limiter: RateLimiter,
}

impl Router {
    /// Constructs a router from validated routes, limits, and restored dedup cache.
    #[must_use]
    pub fn new(
        direct_routes: Vec<DirectRoute>,
        channel_routes: Vec<ChannelRoute>,
        max_chunks: usize,
        dedup: DedupCache,
        rate_limiter: RateLimiter,
    ) -> Self {
        Self {
            direct_routes,
            channel_routes,
            max_chunks: max_chunks.max(1),
            dedup,
            rate_limiter,
        }
    }

    /// Mutable access to the deduplication cache for snapshots and inspection.
    pub fn dedup_mut(&mut self) -> &mut DedupCache {
        &mut self.dedup
    }

    /// Immutable access to the deduplication cache.
    #[must_use]
    pub fn dedup(&self) -> &DedupCache {
        &self.dedup
    }

    /// Evaluates routing, rate-limiting, deduplication, and chunking for one inbound `Message`.
    pub fn route(&mut self, msg: &Message, now_ms: u64) -> RouteDecision {
        let now_secs = now_ms / 1000;
        if self
            .dedup
            .contains(msg.origin_net(), msg.origin_msg_id(), now_secs)
        {
            return RouteDecision::Dropped(DropReason::Duplicate);
        }

        match msg {
            Message::Direct(dm) => self.route_direct(dm, now_ms, now_secs),
            Message::Text(text) => self.route_text(text, now_ms, now_secs),
        }
    }

    fn route_direct(&mut self, dm: &DirectMessage, now_ms: u64, now_secs: u64) -> RouteDecision {
        let matches: Vec<&DirectRoute> = self
            .direct_routes
            .iter()
            .filter(|r| r.matches_sender(&dm.from))
            .collect();

        if matches.is_empty() {
            return RouteDecision::Dropped(DropReason::NoRoute);
        }

        let mut actions = Vec::new();
        for route in &matches {
            if dm.origin_net != Network::Meshtastic {
                if let Some(to) = route.meshtastic_node {
                    match prepare_meshtastic_dm(&route.prefix, &dm.text, self.max_chunks) {
                        Ok(chunks) => actions.push(OutboundAction::MeshtasticDm { to, chunks }),
                        Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                    }
                }
            }
            if dm.origin_net != Network::MeshCore {
                if let Some(prefix_bytes) = route.effective_meshcore_prefix() {
                    match prepare_meshcore_dm(&route.prefix, &dm.text, self.max_chunks) {
                        Ok(chunks) => actions.push(OutboundAction::MeshCoreDm {
                            pubkey_prefix: prefix_bytes,
                            chunks,
                        }),
                        Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                    }
                }
            }
            if dm.origin_net != Network::Nostr {
                if let Some(recipient) = route.nostr_pubkey {
                    let content = format_prefixed(&route.prefix, &dm.text);
                    actions.push(OutboundAction::NostrDm { recipient, content });
                }
            }
        }

        if actions.is_empty() {
            return RouteDecision::Dropped(DropReason::LoopPrevented);
        }

        let source_key = dm.from.to_string();
        if !self.rate_limiter.allow(&source_key, now_ms) {
            return RouteDecision::Dropped(DropReason::RateLimited);
        }

        self.dedup
            .check_and_insert(dm.origin_net, &dm.origin_msg_id, now_secs);
        RouteDecision::Deliver(actions)
    }

    fn route_text(&mut self, msg: &TextMessage, now_ms: u64, now_secs: u64) -> RouteDecision {
        let ChannelKey::Index(idx) = msg.channel else {
            return RouteDecision::Dropped(DropReason::NoRoute);
        };

        let mut actions = Vec::new();
        let mut matched_any = false;
        let mut blocked_by_direction = false;

        for route in &self.channel_routes {
            match msg.origin_net {
                Network::Meshtastic if route.meshtastic_channel == idx => {
                    matched_any = true;
                    if matches!(route.direction, Direction::Both | Direction::MtToMc) {
                        match prepare_meshcore_channel(&route.prefix, &msg.text, self.max_chunks) {
                            Ok(chunks) => actions.push(OutboundAction::MeshCoreChannel {
                                channel: route.meshcore_channel,
                                chunks,
                            }),
                            Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                        }
                    } else {
                        blocked_by_direction = true;
                    }
                }
                Network::MeshCore if u32::from(route.meshcore_channel) == idx => {
                    matched_any = true;
                    if matches!(route.direction, Direction::Both | Direction::McToMt) {
                        let formatted = format_prefixed(&route.prefix, &msg.text);
                        match chunk_text(&formatted, MT_MAX_PAYLOAD, self.max_chunks) {
                            Ok(chunks) => actions.push(OutboundAction::MeshtasticChannel {
                                channel: route.meshtastic_channel,
                                chunks,
                            }),
                            Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                        }
                    } else {
                        blocked_by_direction = true;
                    }
                }
                _ => {}
            }
        }

        if !matched_any {
            return RouteDecision::Dropped(DropReason::NoRoute);
        }
        if actions.is_empty() {
            return RouteDecision::Dropped(if blocked_by_direction {
                DropReason::LoopPrevented
            } else {
                DropReason::NoRoute
            });
        }

        let source_key = msg
            .from
            .as_ref()
            .map_or_else(|| format!("{}:{idx}", msg.origin_net), ToString::to_string);
        if !self.rate_limiter.allow(&source_key, now_ms) {
            return RouteDecision::Dropped(DropReason::RateLimited);
        }

        self.dedup
            .check_and_insert(msg.origin_net, &msg.origin_msg_id, now_secs);
        RouteDecision::Deliver(actions)
    }
}

/// Default `MeshtasticTranslateOptions` re-exported for callers.
#[must_use]
pub fn default_meshtastic_options() -> MeshtasticTranslateOptions {
    MeshtasticTranslateOptions::default()
}
