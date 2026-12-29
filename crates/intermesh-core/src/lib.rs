#![forbid(unsafe_code)]
#![doc = "Hardware-free canonical model, clean-room wire codecs, airtime/dedup, and pure translators for intermesh."]

pub mod airtime;
pub mod chunk;
pub mod dedup;
pub mod error;
pub mod model;
pub mod router;
pub mod translate;
pub mod wire;

pub use airtime::{AirtimeBucket, AirtimeLedger, RateLimiter, DEFAULT_CAP_MS_PER_HOUR, WINDOW_MS};
pub use dedup::{DedupCache, DedupEntry, DedupSnapshot};
pub use error::Error;
pub use model::{CanonicalId, ChannelKey, DirectMessage, Message, Network, TextMessage};
pub use router::{
    ChannelRoute, DirectRoute, Direction, DropReason, OutboundAction, RouteDecision, Router,
};
