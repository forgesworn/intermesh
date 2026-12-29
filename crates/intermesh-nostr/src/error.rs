use std::fmt;

/// Errors returned by Nostr identity, signing, encryption, and NIP-17/78 codecs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NostrError {
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidBech32,
    InvalidSignature,
    InvalidEvent(&'static str),
    InvalidProof(&'static str),
    InvalidPurpose(&'static str),
    InvalidPersonaName(&'static str),
    IndexOverflow,
    Nip44(&'static str),
    Nip17(&'static str),
    Json(String),
}

impl fmt::Display for NostrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey => f.write_str("invalid secp256k1 secret key"),
            Self::InvalidPublicKey => f.write_str("invalid secp256k1 public key"),
            Self::InvalidBech32 => f.write_str("invalid bech32 nsec/npub encoding"),
            Self::InvalidSignature => f.write_str("invalid BIP-340 Schnorr signature"),
            Self::InvalidEvent(msg) => write!(f, "invalid Nostr event: {msg}"),
            Self::InvalidProof(msg) => write!(f, "invalid nsec-tree proof: {msg}"),
            Self::InvalidPurpose(msg) => write!(f, "invalid derivation purpose: {msg}"),
            Self::InvalidPersonaName(msg) => write!(f, "invalid persona name: {msg}"),
            Self::IndexOverflow => f.write_str("derivation index overflow"),
            Self::Nip44(msg) => write!(f, "NIP-44 error: {msg}"),
            Self::Nip17(msg) => write!(f, "NIP-17 error: {msg}"),
            Self::Json(msg) => write!(f, "JSON error: {msg}"),
        }
    }
}

impl std::error::Error for NostrError {}
