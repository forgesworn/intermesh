//! Nostr NIP-19 `npub` encoding/decoding and unwrapped NIP-17 DM types.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};

use crate::error::Error;

/// Decrypted NIP-17/14 rumor payload produced by the Phase 3 Nostr connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrDm {
    pub event_id: [u8; 32],
    pub pubkey: [u8; 32],
    pub recipient: [u8; 32],
    pub created_at: u64,
    pub content: String,
}

/// Outbound NIP-17/14 rumor ready to be gift-wrapped by the Phase 3 Nostr connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrOutboundDm {
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    pub created_at: u64,
    pub content: String,
}

/// Encodes a 32-byte x-only public key as lowercase NIP-19 `npub1...`.
#[must_use]
pub fn encode_npub(pubkey: &[u8; 32]) -> String {
    let hrp = Hrp::parse_unchecked("npub");
    bech32::encode::<Bech32>(hrp, pubkey).expect("32-byte npub fits Bech32")
}

/// Decodes a lowercase NIP-19 Bech32 `npub1...` string into a 32-byte public key.
///
/// Rejects uppercase/mixed-case strings, Bech32m strings, wrong HRPs (`nsec`, `note`),
/// bad checksums, and non-32-byte payloads.
pub fn decode_npub(s: &str) -> Result<[u8; 32], Error> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(Error::InvalidBech32);
    }
    let checked = CheckedHrpstring::new::<Bech32>(s).map_err(|_| Error::InvalidBech32)?;
    if checked.hrp().as_str() != "npub" {
        return Err(Error::InvalidBech32);
    }
    let data: Vec<u8> = checked.byte_iter().collect();
    data.try_into().map_err(|_| Error::InvalidPubkey)
}
