//! NIP-01 Nostr events, canonical ID calculation, BIP-340 Schnorr signing/verification,
//! and NIP-65 relay list parsing.

use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use intermesh_core::model::hex_encode;

use crate::error::NostrError;

pub const KIND_RUMOR_DM: u16 = 14;
pub const KIND_SEAL: u16 = 13;
pub const KIND_GIFT_WRAP: u16 = 1059;
pub const KIND_NIP65_RELAYS: u16 = 10002;
pub const KIND_AUTH: u16 = 22242;
pub const KIND_NIP78_APP_DATA: u16 = 30078;

/// Standard NIP-01 signed Nostr event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// Computes the canonical NIP-01 SHA-256 event ID: `[0, pubkey, created_at, kind, tags, content]`.
pub fn compute_event_id(
    pubkey_hex: &str,
    created_at: u64,
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
) -> Result<[u8; 32], NostrError> {
    let serialized = serde_json::to_string(&(0u8, pubkey_hex, created_at, kind, tags, content))
        .map_err(|e| NostrError::Json(e.to_string()))?;
    let digest = Sha256::digest(serialized.as_bytes());
    Ok(digest.into())
}

/// Signs a Nostr event with `sk` using BIP-340 Schnorr (`sign_raw` over the 32-byte event ID).
pub fn sign_event(
    sk: &[u8; 32],
    created_at: u64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<NostrEvent, NostrError> {
    let mut aux = [0u8; 32];
    getrandom::fill(&mut aux).map_err(|_| NostrError::InvalidSignature)?;
    sign_event_with_aux(sk, created_at, kind, tags, content, &aux)
}

/// Deterministic signing variant taking explicit BIP-340 auxiliary randomness (for tests).
pub fn sign_event_with_aux(
    sk: &[u8; 32],
    created_at: u64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    aux: &[u8; 32],
) -> Result<NostrEvent, NostrError> {
    let signing_key =
        SigningKey::from_bytes(sk.into()).map_err(|_| NostrError::InvalidSecretKey)?;
    let pubkey_bytes: [u8; 32] = signing_key.verifying_key().to_bytes().into();
    let pubkey = hex_encode(&pubkey_bytes);
    let id_bytes = compute_event_id(&pubkey, created_at, kind, &tags, &content)?;
    let sig = signing_key
        .sign_raw(&id_bytes, aux)
        .map_err(|_| NostrError::InvalidSignature)?;
    let sig_bytes: [u8; 64] = sig.to_bytes();

    Ok(NostrEvent {
        id: hex_encode(&id_bytes),
        pubkey,
        created_at,
        kind,
        tags,
        content,
        sig: hex_encode(&sig_bytes),
    })
}

/// Verifies a NIP-01 event's canonical `id` and BIP-340 Schnorr `sig`.
pub fn verify_event(ev: &NostrEvent) -> Result<(), NostrError> {
    let id_bytes = decode_lower_hex::<32>(&ev.id).ok_or(NostrError::InvalidEvent("bad id hex"))?;
    let pubkey_bytes =
        decode_lower_hex::<32>(&ev.pubkey).ok_or(NostrError::InvalidEvent("bad pubkey hex"))?;
    let sig_bytes =
        decode_lower_hex::<64>(&ev.sig).ok_or(NostrError::InvalidEvent("bad sig hex"))?;

    let expected_id = compute_event_id(&ev.pubkey, ev.created_at, ev.kind, &ev.tags, &ev.content)?;
    if expected_id != id_bytes {
        return Err(NostrError::InvalidEvent("id does not match content hash"));
    }

    let vk = VerifyingKey::from_bytes((&pubkey_bytes).into())
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let sig =
        Signature::try_from(sig_bytes.as_slice()).map_err(|_| NostrError::InvalidSignature)?;
    vk.verify_raw(&id_bytes, &sig)
        .map_err(|_| NostrError::InvalidSignature)
}

/// Signs a NIP-42 client authentication event (`kind:22242`) for private relays such as Wok.
pub fn build_nip42_auth_event(
    sk: &[u8; 32],
    relay_url: &str,
    challenge: &str,
    created_at: u64,
) -> Result<NostrEvent, NostrError> {
    if relay_url.trim().is_empty() || challenge.trim().is_empty() {
        return Err(NostrError::InvalidEvent(
            "NIP-42 relay and challenge must not be empty",
        ));
    }
    let tags = vec![
        vec!["relay".to_string(), relay_url.to_string()],
        vec!["challenge".to_string(), challenge.to_string()],
    ];
    sign_event(sk, created_at, KIND_AUTH, tags, String::new())
}

/// Extracts `(read_relays, write_relays)` from a kind `10002` NIP-65 relay list event.
#[must_use]
pub fn parse_nip65_relays(ev: &NostrEvent, allow_insecure_ws: bool) -> (Vec<String>, Vec<String>) {
    if ev.kind != KIND_NIP65_RELAYS {
        return (Vec::new(), Vec::new());
    }
    let mut read = Vec::new();
    let mut write = Vec::new();
    for tag in &ev.tags {
        if tag.first().map(String::as_str) != Some("r") {
            continue;
        }
        let Some(url) = tag.get(1) else {
            continue;
        };
        if !is_allowed_relay_url(url, allow_insecure_ws) {
            continue;
        }
        match tag.get(2).map(String::as_str) {
            None | Some("") => {
                push_unique(&mut read, url);
                push_unique(&mut write, url);
            }
            Some("read") => push_unique(&mut read, url),
            Some("write") => push_unique(&mut write, url),
            Some(_) => {}
        }
    }
    (read, write)
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

/// Validates a relay WebSocket URL scheme (`wss://`, or `ws://` when permitted).
#[must_use]
pub fn is_allowed_relay_url(url: &str, allow_insecure_ws: bool) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        return !rest.is_empty();
    }
    if allow_insecure_ws {
        if let Some(rest) = trimmed.strip_prefix("ws://") {
            return !rest.is_empty();
        }
    }
    false
}

/// Decodes an exact lowercase hex string into a fixed-size byte array.
pub(crate) fn decode_lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}
