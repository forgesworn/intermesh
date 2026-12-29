use crate::chunk::format_prefixed;
use crate::error::Error;
use crate::model::{hex_encode, CanonicalId, DirectMessage, Message, Network};
use crate::wire::nostr::{NostrDm, NostrOutboundDm};

/// Translates an unwrapped inbound NIP-17 DM into a canonical `Message`.
pub fn from_nostr_dm(dm: &NostrDm, self_pubkey: [u8; 32]) -> Result<Option<Message>, Error> {
    if dm.pubkey == self_pubkey {
        return Ok(None);
    }
    if dm.recipient != self_pubkey {
        return Ok(None);
    }
    if dm.content.is_empty() {
        return Ok(None);
    }

    Ok(Some(Message::Direct(DirectMessage {
        from: CanonicalId::Nostr(dm.pubkey),
        to: CanonicalId::Nostr(dm.recipient),
        text: dm.content.clone(),
        origin_net: Network::Nostr,
        origin_msg_id: hex_encode(&dm.event_id),
        rx_time: dm.created_at,
    })))
}

/// Formats an outbound NIP-17 DM rumor for the Phase 3 Nostr connector.
pub fn prepare_nostr_dm(
    sender: [u8; 32],
    recipient: [u8; 32],
    created_at: u64,
    prefix: &str,
    text: &str,
) -> Result<NostrOutboundDm, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    Ok(NostrOutboundDm {
        sender,
        recipient,
        created_at,
        content: format_prefixed(prefix, text),
    })
}
