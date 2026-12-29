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

/// Allowed traffic direction for a KithMoot room route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KithMootDirection {
    Both,
    ToKithMoot,
    FromKithMoot,
}

/// A configured bridge between a KithMoot room channel and local radio targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KithMootRoute {
    pub name: String,
    pub room_channel: String,
    pub meshtastic_channel: Option<u32>,
    pub meshtastic_node: Option<u32>,
    pub meshcore_channel: Option<u8>,
    pub meshcore_prefix: Option<[u8; 6]>,
    pub direction: KithMootDirection,
    pub prefix: String,
}

/// A configured multi-contact `@alias` entry addressable across bridged networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub alias: String,
    pub meshtastic_node: Option<u32>,
    pub meshcore_pubkey: Option<[u8; 32]>,
    pub meshcore_prefix: Option<[u8; 6]>,
    pub nostr_pubkey: Option<[u8; 32]>,
    pub prefix: String,
}

impl Contact {
    fn matches_sender(&self, id: &CanonicalId) -> bool {
        endpoint_matches(
            id,
            self.meshtastic_node,
            self.meshcore_pubkey.as_ref(),
            self.meshcore_prefix.as_ref(),
            self.nostr_pubkey.as_ref(),
        )
    }

    fn effective_meshcore_prefix(&self) -> Option<[u8; 6]> {
        resolve_mc_prefix(self.meshcore_prefix, self.meshcore_pubkey)
    }
}

/// Parses an `@alias body` or `@alias: body` prefix for multi-contact direct routing.
#[must_use]
pub fn parse_alias_address(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('@')?;
    let bytes = rest.as_bytes();
    let mut alias_end = 0usize;
    while alias_end < bytes.len()
        && alias_end < 32
        && (bytes[alias_end].is_ascii_alphanumeric()
            || bytes[alias_end] == b'-'
            || bytes[alias_end] == b'_')
    {
        alias_end += 1;
    }
    if alias_end == 0 || alias_end >= bytes.len() {
        return None;
    }
    let next = bytes[alias_end];
    let after_sep = if next == b':' {
        &rest[alias_end + 1..]
    } else if next.is_ascii_whitespace() {
        &rest[alias_end..]
    } else {
        return None;
    };
    let body = after_sep.trim_start();
    if body.is_empty() {
        return None;
    }
    Some((&rest[..alias_end], body))
}

fn endpoint_matches(
    id: &CanonicalId,
    mt: Option<u32>,
    mc_full: Option<&[u8; 32]>,
    mc_prefix: Option<&[u8; 6]>,
    nostr: Option<&[u8; 32]>,
) -> bool {
    match id {
        CanonicalId::Meshtastic(n) => mt == Some(*n),
        CanonicalId::MeshCoreFull(full) => {
            mc_full == Some(full) || mc_prefix.is_some_and(|prefix| full[..6] == *prefix)
        }
        CanonicalId::MeshCorePrefix(prefix) => {
            mc_prefix == Some(prefix) || mc_full.is_some_and(|full| full[..6] == *prefix)
        }
        CanonicalId::Nostr(pk) => nostr == Some(pk),
    }
}

fn resolve_mc_prefix(prefix: Option<[u8; 6]>, full: Option<[u8; 32]>) -> Option<[u8; 6]> {
    prefix.or_else(|| {
        full.map(|k| {
            let mut p = [0u8; 6];
            p.copy_from_slice(&k[..6]);
            p
        })
    })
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
        endpoint_matches(
            id,
            self.meshtastic_node,
            self.meshcore_pubkey.as_ref(),
            self.meshcore_prefix.as_ref(),
            self.nostr_pubkey.as_ref(),
        )
    }

    fn effective_meshcore_prefix(&self) -> Option<[u8; 6]> {
        resolve_mc_prefix(self.meshcore_prefix, self.meshcore_pubkey)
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
    KithMootSay {
        channel: Option<String>,
        text: String,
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
///
/// ```
/// use intermesh_core::{
///     AirtimeLedger, CanonicalId, DedupCache, DirectMessage, DirectRoute, Message, Network,
///     RateLimiter, RouteDecision, Router,
/// };
///
/// let route = DirectRoute {
///     name: "alice".into(),
///     meshtastic_node: Some(0x2000_0002),
///     meshcore_pubkey: None,
///     meshcore_prefix: Some([0x22; 6]),
///     nostr_pubkey: None,
///     prefix: "[Alice] ".into(),
/// };
/// let mut router = Router::new(vec![route], vec![], 3, DedupCache::default(), RateLimiter::default());
/// let dm = Message::Direct(DirectMessage {
///     from: CanonicalId::Meshtastic(0x2000_0002),
///     to: CanonicalId::Meshtastic(0x1000_0001),
///     text: "ping".into(),
///     origin_net: Network::Meshtastic,
///     origin_msg_id: "id-1".into(),
///     rx_time: 100,
/// });
/// assert!(matches!(router.route(&dm, 100_000), RouteDecision::Deliver(_)));
/// ```
#[derive(Debug, Clone)]
pub struct Router {
    direct_routes: Vec<DirectRoute>,
    channel_routes: Vec<ChannelRoute>,
    kithmoot_routes: Vec<KithMootRoute>,
    contacts: Vec<Contact>,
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
            kithmoot_routes: Vec::new(),
            contacts: Vec::new(),
            max_chunks: max_chunks.max(1),
            dedup,
            rate_limiter,
        }
    }

    /// Attaches KithMoot room bridge routes to this router.
    #[must_use]
    pub fn with_kithmoot_routes(mut self, kithmoot_routes: Vec<KithMootRoute>) -> Self {
        self.kithmoot_routes = kithmoot_routes;
        self
    }

    /// Attaches configured multi-contact `@alias` endpoints to this router.
    #[must_use]
    pub fn with_contacts(mut self, contacts: Vec<Contact>) -> Self {
        self.contacts = contacts;
        self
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
        if let Some((raw_alias, body)) = parse_alias_address(&dm.text) {
            if let Some(target) = self
                .contacts
                .iter()
                .find(|c| c.alias.eq_ignore_ascii_case(raw_alias))
            {
                return self.route_contact_dm(dm, target.clone(), body, now_ms, now_secs);
            }
        }

        let matches: Vec<&DirectRoute> = self
            .direct_routes
            .iter()
            .filter(|r| r.matches_sender(&dm.from))
            .collect();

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

        let mut matched_kithmoot = false;
        let mut blocked_kithmoot = false;
        for kr in &self.kithmoot_routes {
            let matches_dm = match dm.from {
                CanonicalId::Meshtastic(n) => kr.meshtastic_node == Some(n),
                CanonicalId::MeshCoreFull(full) => {
                    kr.meshcore_prefix.is_some_and(|p| full[..6] == p)
                }
                CanonicalId::MeshCorePrefix(p) => kr.meshcore_prefix == Some(p),
                _ => false,
            };
            if matches_dm {
                matched_kithmoot = true;
                if matches!(
                    kr.direction,
                    KithMootDirection::Both | KithMootDirection::ToKithMoot
                ) {
                    let channel = (kr.room_channel != "chat").then(|| kr.room_channel.clone());
                    actions.push(OutboundAction::KithMootSay {
                        channel,
                        text: format_prefixed(&kr.prefix, &dm.text),
                    });
                } else {
                    blocked_kithmoot = true;
                }
            }
        }

        if matches.is_empty() && !matched_kithmoot {
            return RouteDecision::Dropped(DropReason::NoRoute);
        }

        if actions.is_empty() {
            return RouteDecision::Dropped(if blocked_kithmoot || !matches.is_empty() {
                DropReason::LoopPrevented
            } else {
                DropReason::NoRoute
            });
        }

        let source_key = dm.from.to_string();
        if !self.rate_limiter.allow(&source_key, now_ms) {
            return RouteDecision::Dropped(DropReason::RateLimited);
        }

        self.dedup
            .check_and_insert(dm.origin_net, &dm.origin_msg_id, now_secs);
        RouteDecision::Deliver(actions)
    }

    fn route_contact_dm(
        &mut self,
        dm: &DirectMessage,
        target: Contact,
        body: &str,
        now_ms: u64,
        now_secs: u64,
    ) -> RouteDecision {
        let sender_contact = self.contacts.iter().find(|c| c.matches_sender(&dm.from));
        let sender_route = self
            .direct_routes
            .iter()
            .find(|r| r.matches_sender(&dm.from));
        if sender_contact.is_none() && sender_route.is_none() {
            return RouteDecision::Dropped(DropReason::NoRoute);
        }

        let sender_prefix = sender_contact
            .map(|c| c.prefix.clone())
            .or_else(|| sender_route.map(|r| r.prefix.clone()))
            .unwrap_or_else(|| format!("[{}] ", dm.from));

        let mut actions = Vec::new();
        if let Some(to) = target.meshtastic_node {
            if CanonicalId::Meshtastic(to) != dm.from {
                match prepare_meshtastic_dm(&sender_prefix, body, self.max_chunks) {
                    Ok(chunks) => actions.push(OutboundAction::MeshtasticDm { to, chunks }),
                    Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                }
            }
        }
        if let Some(prefix_bytes) = target.effective_meshcore_prefix() {
            if dm.from.meshcore_prefix() != Some(prefix_bytes) {
                match prepare_meshcore_dm(&sender_prefix, body, self.max_chunks) {
                    Ok(chunks) => actions.push(OutboundAction::MeshCoreDm {
                        pubkey_prefix: prefix_bytes,
                        chunks,
                    }),
                    Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                }
            }
        }
        if let Some(recipient) = target.nostr_pubkey {
            if CanonicalId::Nostr(recipient) != dm.from {
                let content = format_prefixed(&sender_prefix, body);
                actions.push(OutboundAction::NostrDm { recipient, content });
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
        if msg.origin_net == Network::KithMoot {
            return self.route_from_kithmoot(msg, now_ms, now_secs);
        }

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

        for kr in &self.kithmoot_routes {
            let matches_ch = match msg.origin_net {
                Network::Meshtastic => kr.meshtastic_channel == Some(idx),
                Network::MeshCore => kr.meshcore_channel.is_some_and(|ch| u32::from(ch) == idx),
                _ => false,
            };
            if matches_ch {
                matched_any = true;
                if matches!(
                    kr.direction,
                    KithMootDirection::Both | KithMootDirection::ToKithMoot
                ) {
                    let channel = (kr.room_channel != "chat").then(|| kr.room_channel.clone());
                    actions.push(OutboundAction::KithMootSay {
                        channel,
                        text: format_prefixed(&kr.prefix, &msg.text),
                    });
                } else {
                    blocked_by_direction = true;
                }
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

    fn route_from_kithmoot(
        &mut self,
        msg: &TextMessage,
        now_ms: u64,
        now_secs: u64,
    ) -> RouteDecision {
        let ChannelKey::Named(ref chan_name) = msg.channel else {
            return RouteDecision::Dropped(DropReason::NoRoute);
        };

        let mut actions = Vec::new();
        let mut matched_any = false;
        let mut blocked = false;

        for kr in &self.kithmoot_routes {
            if &kr.room_channel != chan_name {
                continue;
            }
            matched_any = true;
            if !matches!(
                kr.direction,
                KithMootDirection::Both | KithMootDirection::FromKithMoot
            ) {
                blocked = true;
                continue;
            }
            if let Some(ch) = kr.meshtastic_channel {
                let formatted = format_prefixed(&kr.prefix, &msg.text);
                match chunk_text(&formatted, MT_MAX_PAYLOAD, self.max_chunks) {
                    Ok(chunks) => actions.push(OutboundAction::MeshtasticChannel {
                        channel: ch,
                        chunks,
                    }),
                    Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                }
            }
            if let Some(to) = kr.meshtastic_node {
                match prepare_meshtastic_dm(&kr.prefix, &msg.text, self.max_chunks) {
                    Ok(chunks) => actions.push(OutboundAction::MeshtasticDm { to, chunks }),
                    Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                }
            }
            if let Some(ch) = kr.meshcore_channel {
                match prepare_meshcore_channel(&kr.prefix, &msg.text, self.max_chunks) {
                    Ok(chunks) => actions.push(OutboundAction::MeshCoreChannel {
                        channel: ch,
                        chunks,
                    }),
                    Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                }
            }
            if let Some(pubkey_prefix) = kr.meshcore_prefix {
                match prepare_meshcore_dm(&kr.prefix, &msg.text, self.max_chunks) {
                    Ok(chunks) => actions.push(OutboundAction::MeshCoreDm {
                        pubkey_prefix,
                        chunks,
                    }),
                    Err(e) => return RouteDecision::Dropped(DropReason::FormatError(e)),
                }
            }
        }

        if !matched_any {
            return RouteDecision::Dropped(DropReason::NoRoute);
        }
        if actions.is_empty() {
            return RouteDecision::Dropped(if blocked {
                DropReason::LoopPrevented
            } else {
                DropReason::NoRoute
            });
        }

        let source_key = format!("kithmoot:{chan_name}");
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
