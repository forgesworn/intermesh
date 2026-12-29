use sha2::{Digest, Sha256};

use crate::chunk::{chunk_text, format_prefixed};
use crate::error::Error;
use crate::model::{
    hex_encode, CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage,
};
use crate::wire::meshcore::{
    ChannelMessage, ContactMessage, MAX_TEXT_BYTES, RECOMMENDED_CHANNEL_TEXT_BYTES, TXT_TYPE_PLAIN,
    TXT_TYPE_SIGNED_PLAIN,
};

/// Translates an inbound MeshCore contact DM frame into a canonical `Message`.
pub fn from_meshcore_contact(
    msg: &ContactMessage,
    self_pubkey: [u8; 32],
    resolved_sender: Option<[u8; 32]>,
) -> Result<Option<Message>, Error> {
    if msg.txt_type != TXT_TYPE_PLAIN && msg.txt_type != TXT_TYPE_SIGNED_PLAIN {
        return Ok(None);
    }
    if msg.text.is_empty() {
        return Ok(None);
    }
    if let Some(full) = resolved_sender {
        if full == self_pubkey {
            return Ok(None);
        }
    } else if msg.pubkey_prefix == self_pubkey[..6] {
        return Ok(None);
    }

    let from = match resolved_sender {
        Some(full) => CanonicalId::MeshCoreFull(full),
        None => CanonicalId::MeshCorePrefix(msg.pubkey_prefix),
    };

    let mut hasher = Sha256::new();
    hasher.update(b"intermesh:mc:dm:v1");
    hasher.update(msg.pubkey_prefix);
    hasher.update(msg.timestamp.to_le_bytes());
    hasher.update(msg.text.as_bytes());
    let digest = hasher.finalize();

    Ok(Some(Message::Direct(DirectMessage {
        from,
        to: CanonicalId::MeshCoreFull(self_pubkey),
        text: msg.text.clone(),
        origin_net: Network::MeshCore,
        origin_msg_id: hex_encode(&digest),
        rx_time: u64::from(msg.timestamp),
    })))
}

/// Translates an inbound MeshCore channel message frame into a canonical `Message`.
pub fn from_meshcore_channel(msg: &ChannelMessage) -> Result<Option<Message>, Error> {
    if msg.txt_type != TXT_TYPE_PLAIN && msg.txt_type != TXT_TYPE_SIGNED_PLAIN {
        return Ok(None);
    }
    if msg.text.is_empty() {
        return Ok(None);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"intermesh:mc:ch:v1");
    hasher.update([msg.channel_idx]);
    hasher.update(msg.timestamp.to_le_bytes());
    hasher.update(msg.text.as_bytes());
    let digest = hasher.finalize();

    Ok(Some(Message::Text(TextMessage {
        from: None,
        channel: ChannelKey::Index(u32::from(msg.channel_idx)),
        text: msg.text.clone(),
        origin_net: Network::MeshCore,
        origin_msg_id: hex_encode(&digest),
        rx_time: u64::from(msg.timestamp),
    })))
}

/// Formats and chunks an outbound MeshCore DM within `MAX_TEXT_BYTES` (160 bytes).
pub fn prepare_meshcore_dm(
    prefix: &str,
    text: &str,
    max_chunks: usize,
) -> Result<Vec<String>, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    let formatted = format_prefixed(prefix, text);
    chunk_text(&formatted, MAX_TEXT_BYTES, max_chunks)
}

/// Formats and chunks an outbound MeshCore channel message within `RECOMMENDED_CHANNEL_TEXT_BYTES` (133 bytes).
pub fn prepare_meshcore_channel(
    prefix: &str,
    text: &str,
    max_chunks: usize,
) -> Result<Vec<String>, Error> {
    if text.is_empty() {
        return Err(Error::TextEmpty);
    }
    let formatted = format_prefixed(prefix, text);
    chunk_text(&formatted, RECOMMENDED_CHANNEL_TEXT_BYTES, max_chunks)
}
