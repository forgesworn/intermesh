use std::fmt;
use std::str::FromStr;

use crate::error::Error;
use crate::wire::nostr::{decode_npub, encode_npub};

/// Supported networks bridged by `intermesh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Network {
    Meshtastic,
    MeshCore,
    Nostr,
    KithMoot,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Meshtastic => f.write_str("meshtastic"),
            Self::MeshCore => f.write_str("meshcore"),
            Self::Nostr => f.write_str("nostr"),
            Self::KithMoot => f.write_str("kithmoot"),
        }
    }
}

/// Canonical cross-network identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CanonicalId {
    /// Meshtastic 32-bit node number (`mt:!deadbeef`).
    Meshtastic(u32),
    /// Full 32-byte MeshCore Ed25519 public key (`mc:<64-hex>`).
    MeshCoreFull([u8; 32]),
    /// 6-byte MeshCore public key prefix (`mc:<12-hex>`).
    MeshCorePrefix([u8; 6]),
    /// 32-byte Nostr x-only public key (`nostr:npub1...`).
    Nostr([u8; 32]),
}

impl CanonicalId {
    /// Returns the 6-byte MeshCore key prefix when this is a MeshCore identifier.
    #[must_use]
    pub fn meshcore_prefix(&self) -> Option<[u8; 6]> {
        match self {
            Self::MeshCoreFull(full) => {
                let mut prefix = [0u8; 6];
                prefix.copy_from_slice(&full[..6]);
                Some(prefix)
            }
            Self::MeshCorePrefix(prefix) => Some(*prefix),
            Self::Meshtastic(_) | Self::Nostr(_) => None,
        }
    }

    /// Returns the network associated with this identifier.
    #[must_use]
    pub fn network(&self) -> Network {
        match self {
            Self::Meshtastic(_) => Network::Meshtastic,
            Self::MeshCoreFull(_) | Self::MeshCorePrefix(_) => Network::MeshCore,
            Self::Nostr(_) => Network::Nostr,
        }
    }
}

impl fmt::Display for CanonicalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Meshtastic(num) => write!(f, "mt:!{num:08x}"),
            Self::MeshCoreFull(key) => write!(f, "mc:{}", hex_encode(key)),
            Self::MeshCorePrefix(prefix) => write!(f, "mc:{}", hex_encode(prefix)),
            Self::Nostr(key) => write!(f, "nostr:{}", encode_npub(key)),
        }
    }
}

impl FromStr for CanonicalId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(rest) = s.strip_prefix("mt:!") {
            if rest.len() != 8 || !rest.bytes().all(is_lower_hex) {
                return Err(Error::InvalidId(
                    "expected 8 lowercase hex digits after mt:!",
                ));
            }
            let num = u32::from_str_radix(rest, 16)
                .map_err(|_| Error::InvalidId("invalid meshtastic node number"))?;
            return Ok(Self::Meshtastic(num));
        }

        if let Some(rest) = s.strip_prefix("mc:") {
            return match rest.len() {
                64 => {
                    let bytes = decode_lower_hex_exact::<32>(rest).ok_or(Error::InvalidId(
                        "expected 64 lowercase hex chars after mc:",
                    ))?;
                    Ok(Self::MeshCoreFull(bytes))
                }
                12 => {
                    let bytes = decode_lower_hex_exact::<6>(rest).ok_or(Error::InvalidId(
                        "expected 12 lowercase hex chars after mc:",
                    ))?;
                    Ok(Self::MeshCorePrefix(bytes))
                }
                _ => Err(Error::InvalidId(
                    "mc: key must be 12 or 64 lowercase hex chars",
                )),
            };
        }

        if let Some(rest) = s.strip_prefix("nostr:") {
            let key = decode_npub(rest)?;
            return Ok(Self::Nostr(key));
        }

        Err(Error::InvalidId("expected mt:!, mc:, or nostr: prefix"))
    }
}

/// Channel identifier for broadcast/group text messages.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ChannelKey {
    Index(u32),
    Named(String),
}

/// A 1:1 direct message routed across networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectMessage {
    pub from: CanonicalId,
    pub to: CanonicalId,
    pub text: String,
    pub origin_net: Network,
    pub origin_msg_id: String,
    pub rx_time: u64,
}

/// A channel/group text message. `from` is `None` when the source protocol carries no sender key
/// (for example MeshCore channel messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMessage {
    pub from: Option<CanonicalId>,
    pub channel: ChannelKey,
    pub text: String,
    pub origin_net: Network,
    pub origin_msg_id: String,
    pub rx_time: u64,
}

/// Protocol-agnostic message handled by the router and translators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Direct(DirectMessage),
    Text(TextMessage),
}

impl Message {
    #[must_use]
    pub fn origin_net(&self) -> Network {
        match self {
            Self::Direct(m) => m.origin_net,
            Self::Text(m) => m.origin_net,
        }
    }

    #[must_use]
    pub fn origin_msg_id(&self) -> &str {
        match self {
            Self::Direct(m) => &m.origin_msg_id,
            Self::Text(m) => &m.origin_msg_id,
        }
    }

    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Direct(m) => &m.text,
            Self::Text(m) => &m.text,
        }
    }

    #[must_use]
    pub fn rx_time(&self) -> u64 {
        match self {
            Self::Direct(m) => m.rx_time,
            Self::Text(m) => m.rx_time,
        }
    }

    /// Deduplication key `(origin_net, origin_msg_id)`.
    #[must_use]
    pub fn dedup_key(&self) -> (Network, &str) {
        (self.origin_net(), self.origin_msg_id())
    }
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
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
