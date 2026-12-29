use std::fmt;

/// Errors returned by `intermesh-core` codecs, identifiers, chunking, and translators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    FrameTooLarge { len: usize, max: usize },
    MalformedFrame(&'static str),
    InvalidUtf8,
    InvalidId(&'static str),
    InvalidPubkey,
    InvalidBech32,
    TextEmpty,
    ChunkLimitExceeded { count: usize, max: usize },
    ChunkMaxTooSmall { max_bytes: usize },
    UnsupportedTxtType(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame length {len} exceeds maximum {max} bytes")
            }
            Self::MalformedFrame(msg) => write!(f, "malformed frame: {msg}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 payload"),
            Self::InvalidId(msg) => write!(f, "invalid canonical id: {msg}"),
            Self::InvalidPubkey => f.write_str("invalid public key length or encoding"),
            Self::InvalidBech32 => f.write_str("invalid bech32 npub encoding"),
            Self::TextEmpty => f.write_str("message text must not be empty"),
            Self::ChunkLimitExceeded { count, max } => {
                write!(f, "message requires {count} chunks, exceeding limit {max}")
            }
            Self::ChunkMaxTooSmall { max_bytes } => {
                write!(
                    f,
                    "chunk byte limit {max_bytes} is too small for prefix and character"
                )
            }
            Self::UnsupportedTxtType(t) => write!(f, "unsupported text type: {t}"),
        }
    }
}

impl std::error::Error for Error {}
